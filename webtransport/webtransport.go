// Package webtransport implements the stream, datagram, and session APIs
// for WebTransport over HTTP/3 (draft-ietf-webtrans-http3-16 and -17).
// github.com/luzhuzai/LQUIC/http3 supplies the native transport and multiplexes CONNECT streams.
package webtransport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
)

const (
	// BidirectionalStreamType is the WebTransport bidirectional
	// stream type, encoded as a QUIC variable-length integer.
	BidirectionalStreamType uint64 = 0x41
	// UnidirectionalStreamType is the WebTransport unidirectional
	// stream type, encoded as a QUIC variable-length integer.
	UnidirectionalStreamType uint64 = 0x54
	// DefaultContextID is used only by opt-in datagram context extensions.
	DefaultContextID uint64 = 0
)

var (
	ErrSessionClosed = errors.New("webtransport: session is closed")
	ErrWrongSession  = errors.New("webtransport: stream belongs to another session")
	ErrWrongStream   = errors.New("webtransport: stream type does not match accept operation")
	ErrContext       = errors.New("webtransport: unsupported datagram context")
)

// Config bounds per-session resources. Zero values select protocol-safe
// defaults. MaxDatagramSize is the largest WebTransport datagram payload,
// excluding the context ID and HTTP/3 routing field.
type Config struct {
	MaxIncomingStreams uint64
	MaxDatagramSize    int
	AcceptedContextIDs []uint64
	OutgoingContextID  uint64
	// UseDatagramContexts adds a non-standard context ID to each datagram.
	// The default mapping sends the application payload unmodified.
	UseDatagramContexts bool
}

// Stream is the byte-stream surface required from the HTTP/3 integration.
// Close finishes the sending direction; implementations should still allow
// reads until the peer finishes or resets its sending direction.
type Stream interface {
	io.Reader
	io.Writer
	io.Closer
}

// SessionTransport is the boundary between WebTransport and HTTP/3.
// Datagram methods carry only the datagram payload after HTTP/3 has consumed
// and routed its quarter-stream ID. AcceptStream must return streams already
// routed to this session and report their direction. OpenStream must allocate
// an HTTP/3 WebTransport stream belonging to this session. CloseSession
// terminates the session using the mechanism supported by the HTTP/3
// integration.
type SessionTransport interface {
	OpenStream(ctx context.Context, unidirectional bool) (Stream, error)
	AcceptStream(ctx context.Context) (stream Stream, unidirectional bool, err error)
	SendDatagram(payload []byte) error
	ReceiveDatagram(ctx context.Context) ([]byte, error)
	CloseSession(code uint64, message string) error
}

// SessionCloseNotifier is optionally implemented by transports that can
// report a peer WT_CLOSE_SESSION capsule or clean CONNECT stream termination.
type SessionCloseNotifier interface {
	CloseNotifications() <-chan SessionCloseInfo
}

// Session is one accepted or initiated WebTransport session. The HTTP/3 layer
// supplies the session ID from the extended CONNECT stream and a transport
// that routes H3 streams/datagrams for that session.
type Session struct {
	id            uint64
	transport     SessionTransport
	cfg           Config
	mu            sync.Mutex
	closed        bool
	activeStreams uint64
	closeOnce     sync.Once
	doneOnce      sync.Once
	closeErr      error
	closeInfo     SessionCloseInfo
	done          chan struct{}
}

type sessionContextKey struct{}

// ContextWithSession associates a negotiated WebTransport session with an
// HTTP request context. HTTP/3 handlers can use SessionFromContext to access
// the session accepted by an extended CONNECT request.
func ContextWithSession(ctx context.Context, session *Session) context.Context {
	return context.WithValue(ctx, sessionContextKey{}, session)
}

// SessionFromContext returns the WebTransport session associated with ctx.
func SessionFromContext(ctx context.Context) (*Session, bool) {
	session, ok := ctx.Value(sessionContextKey{}).(*Session)
	return session, ok && session != nil
}

// NewSession creates a WebTransport session after HTTP/3 extended CONNECT has
// been accepted. sessionID is the QUIC stream ID of the CONNECT request stream.
func NewSession(sessionID uint64, transport SessionTransport, config *Config) (*Session, error) {
	if transport == nil {
		return nil, errors.New("webtransport: session transport is required")
	}
	cfg := Config{MaxIncomingStreams: 100, MaxDatagramSize: 1200, OutgoingContextID: DefaultContextID}
	if config != nil {
		if config.MaxIncomingStreams != 0 {
			cfg.MaxIncomingStreams = config.MaxIncomingStreams
		}
		if config.MaxDatagramSize != 0 {
			cfg.MaxDatagramSize = config.MaxDatagramSize
		}
		cfg.AcceptedContextIDs = append([]uint64(nil), config.AcceptedContextIDs...)
		cfg.OutgoingContextID = config.OutgoingContextID
		cfg.UseDatagramContexts = config.UseDatagramContexts || len(cfg.AcceptedContextIDs) > 0 || cfg.OutgoingContextID != 0
	}
	if cfg.MaxDatagramSize < 0 {
		return nil, errors.New("webtransport: MaxDatagramSize cannot be negative")
	}
	if cfg.MaxIncomingStreams == 0 {
		return nil, errors.New("webtransport: MaxIncomingStreams must be greater than zero")
	}
	session := &Session{id: sessionID, transport: transport, cfg: cfg, done: make(chan struct{})}
	if notifier, ok := transport.(SessionCloseNotifier); ok {
		if notifications := notifier.CloseNotifications(); notifications != nil {
			go func() {
				if info, open := <-notifications; open {
					session.markClosed(info)
				}
			}()
		}
	}
	return session, nil
}

// ID returns the CONNECT request stream ID that identifies this session.
func (s *Session) ID() uint64 { return s.id }

// SendDatagram sends payload using the configured WebTransport context ID.
// The H3 integration adds the quarter-stream ID when encoding an H3 DATAGRAM.
func (s *Session) SendDatagram(payload []byte) error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if s.cfg.MaxDatagramSize > 0 && len(payload) > s.cfg.MaxDatagramSize {
		return fmt.Errorf("webtransport: datagram payload of %d bytes exceeds limit %d", len(payload), s.cfg.MaxDatagramSize)
	}
	if !s.cfg.UseDatagramContexts {
		return s.transport.SendDatagram(payload)
	}
	if !s.acceptsContext(s.cfg.OutgoingContextID) {
		return ErrContext
	}
	framed, err := appendVarint(nil, s.cfg.OutgoingContextID)
	if err != nil {
		return err
	}
	framed = append(framed, payload...)
	return s.transport.SendDatagram(framed)
}

// ReceiveDatagram receives a payload for this session. Datagrams using a
// context ID not listed in AcceptedContextIDs are discarded while waiting for
// the next supported context.
func (s *Session) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	for {
		if err := s.checkOpen(); err != nil {
			return nil, err
		}
		b, err := s.transport.ReceiveDatagram(ctx)
		if err != nil {
			return nil, err
		}
		n := 0
		if s.cfg.UseDatagramContexts {
			var id uint64
			id, n, err = parseVarint(b)
			if err != nil {
				return nil, fmt.Errorf("webtransport: malformed datagram context: %w", err)
			}
			if !s.acceptsContext(id) {
				continue
			}
		}
		payload := append([]byte(nil), b[n:]...)
		if s.cfg.MaxDatagramSize > 0 && len(payload) > s.cfg.MaxDatagramSize {
			continue
		}
		return payload, nil
	}
}

func (s *Session) acceptsContext(id uint64) bool {
	if len(s.cfg.AcceptedContextIDs) == 0 {
		return id == DefaultContextID
	}
	for _, accepted := range s.cfg.AcceptedContextIDs {
		if accepted == id {
			return true
		}
	}
	return false
}

// OpenStream opens an bidirectional WebTransport stream.
func (s *Session) OpenStream(ctx context.Context) (*WebTransportStream, error) {
	return s.openStream(ctx, false)
}

// OpenUniStream opens an unidirectional WebTransport stream.
func (s *Session) OpenUniStream(ctx context.Context) (*WebTransportStream, error) {
	return s.openStream(ctx, true)
}

func (s *Session) openStream(ctx context.Context, uni bool) (*WebTransportStream, error) {
	if err := s.checkOpen(); err != nil {
		return nil, err
	}
	stream, err := s.transport.OpenStream(ctx, uni)
	if err != nil {
		return nil, err
	}
	typ := BidirectionalStreamType
	if uni {
		typ = UnidirectionalStreamType
	}
	prefix, err := appendVarint(nil, typ)
	if err == nil {
		prefix, err = appendVarint(prefix, s.id)
	}
	if err == nil {
		if w, ok := stream.(interface{ WritePreamble([]byte) error }); ok {
			err = w.WritePreamble(prefix)
		} else {
			_, err = writeAll(stream, prefix)
		}
	}
	if err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("webtransport: write stream preamble: %w", err)
	}
	return &WebTransportStream{Stream: stream, SessionID: s.id, Unidirectional: uni}, nil
}

// AcceptStream accepts the next WebTransport stream routed to this session.
// The HTTP/3 integration should perform stream-type parsing and routing before
// returning it; this method validates the type and session ID itself
// as a defense against incorrect routing.
func (s *Session) AcceptStream(ctx context.Context) (*WebTransportStream, error) {
	return s.acceptStream(ctx, false)
}

// AcceptUniStream accepts the next unidirectional WebTransport stream.
func (s *Session) AcceptUniStream(ctx context.Context) (*WebTransportStream, error) {
	return s.acceptStream(ctx, true)
}

func (s *Session) acceptStream(ctx context.Context, wantUni bool) (*WebTransportStream, error) {
	if err := s.checkOpen(); err != nil {
		return nil, err
	}
	var stream Stream
	var err error
	uni := wantUni
	if acceptor, ok := s.transport.(interface {
		AcceptStreamDirection(context.Context, bool) (Stream, error)
	}); ok {
		stream, err = acceptor.AcceptStreamDirection(ctx, wantUni)
	} else {
		stream, uni, err = s.transport.AcceptStream(ctx)
	}
	if err != nil {
		return nil, err
	}
	if uni != wantUni {
		_ = stream.Close()
		return nil, ErrWrongStream
	}
	typ, err := readVarint(stream)
	if err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("webtransport: read stream type: %w", err)
	}
	sessionID, err := readVarint(stream)
	if err != nil {
		_ = stream.Close()
		return nil, fmt.Errorf("webtransport: read stream session ID: %w", err)
	}
	expectedType := BidirectionalStreamType
	if uni {
		expectedType = UnidirectionalStreamType
	}
	if typ != expectedType {
		_ = stream.Close()
		return nil, ErrWrongStream
	}
	if sessionID != s.id {
		_ = stream.Close()
		return nil, ErrWrongSession
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = stream.Close()
		return nil, ErrSessionClosed
	}
	if s.activeStreams >= s.cfg.MaxIncomingStreams {
		s.mu.Unlock()
		_ = stream.Close()
		return nil, errors.New("webtransport: incoming stream limit reached")
	}
	s.activeStreams++
	s.mu.Unlock()
	return &WebTransportStream{Stream: stream, SessionID: s.id, Unidirectional: uni, onClose: func() {
		s.mu.Lock()
		if s.activeStreams > 0 {
			s.activeStreams--
		}
		s.mu.Unlock()
	}}, nil
}

// WebTransportStream carries application data after the stream
// preamble. For a unidirectional stream, Close ends its writable direction.
type WebTransportStream struct {
	Stream
	SessionID      uint64
	Unidirectional bool
	onClose        func()
	releaseOnce    sync.Once
}

// Read delegates application data reads and releases the session's accepted
// stream slot once the peer closes its sending direction.
func (s *WebTransportStream) Read(p []byte) (int, error) {
	n, err := s.Stream.Read(p)
	if err != nil {
		s.release()
	} else if stream, ok := s.Stream.(interface{ ReadDone() <-chan struct{} }); ok {
		select {
		case <-stream.ReadDone():
			s.release()
		default:
		}
	}
	return n, err
}

// Close finishes the stream's sending direction and releases its incoming
// stream slot, when the stream was accepted by this session.
func (s *WebTransportStream) Close() error {
	err := s.Stream.Close()
	s.release()
	return err
}

func (s *WebTransportStream) release() {
	s.releaseOnce.Do(func() {
		if s.onClose != nil {
			s.onClose()
		}
	})
}

// CloseWithError terminates the logical WebTransport session using the
// HTTP/3 integration's session-close mechanism.
func (s *Session) CloseWithError(code uint64, message string) error {
	if _, err := EncodeCloseSessionCapsule(code, message); err != nil {
		return err
	}
	if s.Closed() {
		return nil
	}
	s.closeOnce.Do(func() {
		s.markClosed(SessionCloseInfo{Code: uint32(code), Message: message})
		s.closeErr = s.transport.CloseSession(code, message)
	})
	return s.closeErr
}

// Close closes the logical session with code zero.
func (s *Session) Close() error { return s.CloseWithError(0, "") }

// Closed reports whether Close or CloseWithError was called.
func (s *Session) Closed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

// Done is closed when the local application closes the session or the peer
// terminates it.
func (s *Session) Done() <-chan struct{} { return s.done }

// CloseInfo returns the first observed close details and whether the
// session has terminated. A clean CONNECT stream FIN yields code zero and an
// empty message.
func (s *Session) CloseInfo() (SessionCloseInfo, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeInfo, s.closed
}

// WaitClosed waits for local or peer session termination.
func (s *Session) WaitClosed(ctx context.Context) (SessionCloseInfo, error) {
	if ctx == nil {
		return SessionCloseInfo{}, errors.New("webtransport: nil context")
	}
	select {
	case <-s.done:
		info, _ := s.CloseInfo()
		return info, nil
	case <-ctx.Done():
		return SessionCloseInfo{}, ctx.Err()
	}
}

func (s *Session) markClosed(info SessionCloseInfo) {
	s.mu.Lock()
	if !s.closed {
		s.closeInfo = info
	}
	s.closed = true
	s.mu.Unlock()
	s.doneOnce.Do(func() { close(s.done) })
}

func (s *Session) checkOpen() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrSessionClosed
	}
	return nil
}

func writeAll(w io.Writer, p []byte) (int, error) {
	total := 0
	for total < len(p) {
		n, err := w.Write(p[total:])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func readVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	n := 1 << (first[0] >> 6)
	b := make([]byte, n)
	b[0] = first[0]
	if _, err := io.ReadFull(r, b[1:]); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	v, _, err := parseVarint(b)
	return v, err
}

func parseVarint(b []byte) (uint64, int, error) {
	if len(b) == 0 {
		return 0, 0, io.ErrUnexpectedEOF
	}
	n := 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, io.ErrUnexpectedEOF
	}
	v := uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n, nil
}

func appendVarint(dst []byte, v uint64) ([]byte, error) {
	switch {
	case v < 1<<6:
		return append(dst, byte(v)), nil
	case v < 1<<14:
		return append(dst, byte(v>>8)|0x40, byte(v)), nil
	case v < 1<<30:
		return append(dst, byte(v>>24)|0x80, byte(v>>16), byte(v>>8), byte(v)), nil
	case v < 1<<62:
		return append(dst, byte(v>>56)|0xc0, byte(v>>48), byte(v>>40), byte(v>>32), byte(v>>24), byte(v>>16), byte(v>>8), byte(v)), nil
	default:
		return nil, errors.New("webtransport: value exceeds QUIC variable integer range")
	}
}
