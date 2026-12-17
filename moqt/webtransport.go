package moqt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/luzhuzai/LQUIC/webtransport"
)

const StreamSetup uint64 = 0x2f00

const (
	SessionErrorProtocolViolation uint64 = 0x03
	SessionErrorInvalidRequestID  uint64 = 0x04
)

// WebTransportAdapter binds the draft-22 MOQT session framing to an already
// negotiated WebTransport session over HTTP/3. The caller still negotiates the
// `moqt-22` WT-Available-Protocols value while establishing WebTransport.
// Subgroups and FETCH responses are demultiplexed independently of SETUP.
type WebTransportAdapter struct {
	wt         *webtransport.Session
	role       EndpointRole
	state      *SessionState
	options    []KeyValue
	mu         sync.Mutex
	started    bool
	control    *webtransport.WebTransportStream
	remote     []KeyValue
	ready      chan struct{}
	readyOnce  sync.Once
	err        error
	controlIn  chan Message
	controlOut sync.Mutex
	subgroups  chan *SubgroupReader
	fetches    map[uint64]*pendingFetch
}

// NewWebTransportAdapter constructs a protocol session adapter. Setup options
// are copied and validated before any stream is opened.
func NewWebTransportAdapter(wt *webtransport.Session, role EndpointRole, options []KeyValue) (*WebTransportAdapter, error) {
	if wt == nil {
		return nil, errors.New("moqt: WebTransport session is required")
	}
	if role != ClientEndpoint && role != ServerEndpoint {
		return nil, errors.New("moqt: invalid endpoint role")
	}
	copyOptions := make([]KeyValue, len(options))
	for i, option := range options {
		copyOptions[i] = option
		copyOptions[i].Bytes = append([]byte(nil), option.Bytes...)
	}
	if err := ValidateSetupOptions(copyOptions); err != nil {
		return nil, err
	}
	// PATH and AUTHORITY describe native QUIC URIs, and are forbidden over WT.
	for _, option := range copyOptions {
		if option.Type == 1 || option.Type == 5 {
			return nil, fmt.Errorf("%w: PATH/AUTHORITY setup options are invalid over WebTransport", ErrProtocol)
		}
	}
	return &WebTransportAdapter{wt: wt, role: role, state: NewSessionState(role), options: copyOptions, ready: make(chan struct{}), controlIn: make(chan Message, 16), subgroups: make(chan *SubgroupReader, 16), fetches: make(map[uint64]*pendingFetch)}, nil
}

// Start sends SETUP as the first message on the local MOQT control stream and
// begins accepting the peer's control stream. Both peers must call Start.
func (s *WebTransportAdapter) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started || s.err != nil {
		s.mu.Unlock()
		return fmt.Errorf("%w: adapter already started or failed", ErrProtocol)
	}
	s.started = true
	s.mu.Unlock()
	// Start the inbound reader before opening the outgoing stream. This also
	// avoids waiting on a peer that is synchronously writing its own WT preamble.
	run, cancel := context.WithCancel(context.WithoutCancel(ctx))
	go func() { <-s.wt.Done(); cancel() }()
	go s.acceptStreams(run)

	stream, err := s.wt.OpenUniStream(ctx)
	if err != nil {
		s.fail(err)
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.CancelWrite(1) })
	defer stop()
	setup, err := EncodeSetupMessage(s.options)
	if err != nil {
		_ = stream.Close()
		s.fail(err)
		return err
	}
	encoded, err := setup.MarshalBinary()
	if err != nil {
		_ = stream.Close()
		s.fail(err)
		return err
	}
	// The first SETUP message type also identifies the stream (draft-22 §6.4.1).
	if _, err = writeFull(stream, encoded); err != nil {
		_ = stream.Close()
		s.fail(err)
		return err
	}
	s.mu.Lock()
	s.control = stream
	s.mu.Unlock()
	if err := s.state.MarkSetupSent(); err != nil {
		_ = stream.Close()
		s.fail(err)
		return err
	}
	s.signalReadyIfEstablished()
	return nil
}

// WaitReady waits until this endpoint has sent and validated the peer SETUP.
func (s *WebTransportAdapter) WaitReady(ctx context.Context) error {
	select {
	case <-s.ready:
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.err
	case <-ctx.Done():
		return ctx.Err()
	case <-s.wt.Done():
		return webtransport.ErrSessionClosed
	}
}

// PeerSetupOptions returns a defensive copy of the peer's validated options.
func (s *WebTransportAdapter) PeerSetupOptions() ([]KeyValue, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.state.Ready() || s.err != nil {
		return nil, false
	}
	out := make([]KeyValue, len(s.remote))
	for i, option := range s.remote {
		out[i] = option
		out[i].Bytes = append([]byte(nil), option.Bytes...)
	}
	return out, true
}

func (s *WebTransportAdapter) acceptControl(stream *webtransport.WebTransportStream) {
	message, err := readStreamMessageBody(stream, StreamSetup)
	if err != nil {
		_ = stream.Close()
		s.fail(err)
		return
	}
	options, err := DecodeSetupMessage(message)
	if err != nil {
		_ = stream.Close()
		s.fail(err)
		return
	}
	for _, option := range options {
		if option.Type == 1 || option.Type == 5 {
			_ = stream.Close()
			s.fail(fmt.Errorf("%w: PATH/AUTHORITY setup options are invalid over WebTransport", ErrProtocol))
			return
		}
		// The server cannot consume DELETE or USE_ALIAS authorization tokens in
		// SETUP; draft-22 requires a protocol violation in that case.
		if s.role == ServerEndpoint && option.Type == 3 {
			token, e := ParseAuthorizationToken(option.Bytes)
			if e != nil || token.AliasType == TokenDelete || token.AliasType == TokenUseAlias {
				_ = stream.Close()
				s.fail(fmt.Errorf("%w: invalid server-side SETUP authorization token", ErrProtocol))
				return
			}
		}
	}
	s.mu.Lock()
	s.remote = options
	s.mu.Unlock()
	if err := s.state.MarkSetupReceived(); err != nil {
		_ = stream.Close()
		s.fail(err)
		return
	}
	s.signalReadyIfEstablished()
	// SETUP must be the first message. Keep subsequent control messages
	// available to the application through ReceiveControl.
	for {
		m, e := readStreamMessage(stream)
		if e != nil {
			_ = stream.Close()
			s.fail(fmt.Errorf("%w: control stream ended during session: %v", ErrProtocol, e))
			return
		}
		if m.Type == MsgSetup {
			_ = stream.Close()
			s.fail(fmt.Errorf("%w: duplicate SETUP on control stream", ErrProtocol))
			return
		}
		if m.Type != MsgGoAway {
			_ = stream.Close()
			s.fail(fmt.Errorf("%w: message %#x is not valid on a control stream", ErrProtocol, m.Type))
			return
		}
		if _, err := DecodeMessageFields(m, Draft22ParameterDecoder); err != nil {
			s.fail(err)
			return
		}
		if err := s.state.MarkGoAway(); err != nil {
			_ = stream.Close()
			s.fail(err)
			return
		}
		select {
		case s.controlIn <- m:
		case <-s.wt.Done():
			return
		}
	}
}

func (s *WebTransportAdapter) fail(err error) {
	s.failWithCode(err, SessionErrorProtocolViolation)
}

func (s *WebTransportAdapter) signalReadyIfEstablished() {
	if s.state.Ready() {
		s.readyOnce.Do(func() { close(s.ready) })
	}
}

func (s *WebTransportAdapter) failWithCode(err error, code uint64) {
	s.mu.Lock()
	if s.err == nil {
		s.err = err
	}
	s.mu.Unlock()
	s.readyOnce.Do(func() { close(s.ready) })
	_ = s.wt.CloseWithError(code, "MOQT protocol error")
}

// SendControl sends a draft-22 control message after SETUP completes.
func (s *WebTransportAdapter) SendControl(ctx context.Context, m Message) error {
	if err := s.WaitReady(ctx); err != nil {
		return err
	}
	if m.Type == MsgSetup {
		return fmt.Errorf("%w: SETUP is sent only by Start", ErrProtocol)
	}
	if m.Type != MsgGoAway {
		return fmt.Errorf("%w: only GOAWAY is valid on the control stream", ErrProtocol)
	}
	b, err := m.MarshalBinary()
	if err != nil {
		return err
	}
	s.controlOut.Lock()
	defer s.controlOut.Unlock()
	_, err = writeFull(s.control, b)
	return err
}

// ReceiveControl returns the next peer control message following SETUP.
func (s *WebTransportAdapter) ReceiveControl(ctx context.Context) (Message, error) {
	if err := s.WaitReady(ctx); err != nil {
		return Message{}, err
	}
	select {
	case m := <-s.controlIn:
		return m, nil
	case <-ctx.Done():
		return Message{}, ctx.Err()
	case <-s.wt.Done():
		return Message{}, webtransport.ErrSessionClosed
	}
}

// RoundTripRequest performs a single exchange. Use OpenRequest for
// subscriptions and publications that send additional stream messages.
func (s *WebTransportAdapter) RoundTripRequest(ctx context.Context, typ MessageType, fields MessageFields, decoder ParameterDecoder) (Message, MessageFields, error) {
	if typ == MsgPublish || typ == MsgSubscribe {
		return Message{}, MessageFields{}, fmt.Errorf("%w: a live request requires OpenRequest", ErrProtocol)
	}
	r, err := s.openRequest(ctx, typ, fields, decoder, nil, true)
	if err != nil {
		return Message{}, MessageFields{}, err
	}
	return r.Message, r.Fields, nil
}

// OpenRequest sends a request and reads its first response without closing the
// sending direction. Responses implicitly identify their request by stream.
// Callers own the stream and must finish it or abandon it with CancelRead.
func (s *WebTransportAdapter) OpenRequest(ctx context.Context, typ MessageType, fields MessageFields) (*IncomingRequest, error) {
	return s.openRequest(ctx, typ, fields, Draft22ParameterDecoder, nil, false)
}

func (s *WebTransportAdapter) openRequest(ctx context.Context, typ MessageType, fields MessageFields, decoder ParameterDecoder, pending *pendingFetch, fin bool) (*IncomingRequest, error) {
	if err := s.WaitReady(ctx); err != nil {
		return nil, err
	}
	if !isFirstRequest(typ) || !s.state.CanInitiateRequest() {
		return nil, fmt.Errorf("%w: request disallowed", ErrProtocol)
	}
	id, err := s.state.NextRequestID()
	if err != nil {
		return nil, err
	}
	fields.RequestID = id
	encoded, err := fields.MarshalMessage(typ)
	if err != nil {
		return nil, err
	}
	stream, err := s.wt.OpenStream(ctx)
	if err != nil {
		return nil, err
	}
	if pending != nil {
		s.mu.Lock()
		pending.id = id
		s.fetches[id] = pending
		s.mu.Unlock()
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.CancelRead(1); _ = stream.CancelWrite(1) })
	defer stop()
	if _, err = writeFull(stream, encoded); err == nil && fin {
		err = stream.Close()
	}
	var m Message
	if err == nil {
		m, err = readStreamMessage(stream)
	}
	if err != nil {
		_ = stream.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, err
	}
	expected := MsgRequestOK
	switch typ {
	case MsgSubscribe:
		expected = MsgSubscribeOK
	case MsgFetch:
		expected = MsgFetchOK
	}
	if m.Type != expected && m.Type != MsgRequestError {
		err = fmt.Errorf("%w: unexpected response %#x to request %#x", ErrProtocol, m.Type, typ)
		s.fail(err)
		return nil, err
	}
	f, err := DecodeMessageFields(m, decoder)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if m.Type == MsgRequestOK && typ != MsgTrackStatus && len(f.TrackProperties) != 0 {
		s.fail(ErrProtocol)
		return nil, ErrProtocol
	}
	f.RequestID = id
	return &IncomingRequest{Stream: stream, Message: m, Fields: f}, nil
}

// IncomingRequest represents one validated peer request stream. Applications
// can respond on the same stream using Respond; Close sends FIN.
type IncomingRequest struct {
	Stream  *webtransport.WebTransportStream
	Message Message
	Fields  MessageFields
}

func (r *IncomingRequest) Respond(m Message) error {
	b, err := m.MarshalBinary()
	if err != nil {
		return err
	}
	if _, err = writeFull(r.Stream, b); err != nil {
		return err
	}
	return r.Stream.Close()
}

func (s *WebTransportAdapter) AcceptRequest(ctx context.Context, decoder ParameterDecoder) (*IncomingRequest, error) {
	if err := s.WaitReady(ctx); err != nil {
		return nil, err
	}
	stream, err := s.wt.AcceptStream(ctx)
	if err != nil {
		return nil, err
	}
	return s.readRequest(ctx, stream, decoder)
}

func (s *WebTransportAdapter) readRequest(ctx context.Context, stream *webtransport.WebTransportStream, decoder ParameterDecoder) (*IncomingRequest, error) {
	stop := context.AfterFunc(ctx, func() { _ = stream.CancelRead(1) })
	defer stop()
	m, err := readStreamMessage(stream)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	if !isFirstRequest(m.Type) {
		_ = stream.Close()
		return nil, fmt.Errorf("%w: request stream does not begin with a request", ErrProtocol)
	}
	f, err := DecodeMessageFields(m, decoder)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	peerRole := ClientEndpoint
	if s.role == ClientEndpoint {
		peerRole = ServerEndpoint
	}
	if err := s.state.ValidateRequestID(peerRole, f.RequestID); err != nil {
		_ = stream.Close()
		s.failWithCode(err, SessionErrorInvalidRequestID)
		return nil, err
	}
	return &IncomingRequest{Stream: stream, Message: m, Fields: f}, nil
}

func isFirstRequest(t MessageType) bool {
	switch t {
	case MsgTrackStatus, MsgSubscribe, MsgPublish, MsgFetch, MsgPublishNamespace, MsgSubscribeNamespace, MsgSubscribeTracks:
		return true
	}
	return false
}

// SendObjectDatagram and ReceiveObjectDatagram carry draft-22 OBJECT_DATAGRAM
// payloads over the negotiated WebTransport default context.
func (s *WebTransportAdapter) SendObjectDatagram(object Object, defaultPriority bool) error {
	if !s.state.Ready() {
		return fmt.Errorf("%w: setup incomplete", ErrProtocol)
	}
	payload, err := EncodeObjectDatagram(object, defaultPriority)
	if err != nil {
		return err
	}
	return s.wt.SendDatagram(payload)
}

func (s *WebTransportAdapter) ReceiveObjectDatagram(ctx context.Context) (Object, error) {
	if err := s.WaitReady(ctx); err != nil {
		return Object{}, err
	}
	for {
		payload, err := s.wt.ReceiveDatagram(ctx)
		if err != nil {
			return Object{}, err
		}
		if len(payload) > 0 {
			off := 0
			typ, e := readVarint(payload, &off)
			if e != nil {
				s.fail(e)
				return Object{}, e
			}
			if typ == DatagramPadding {
				for _, b := range payload[off:] {
					if b != 0 {
						s.fail(fmt.Errorf("%w: nonzero padding datagram", ErrProtocol))
						return Object{}, ErrProtocol
					}
				}
				continue
			}
		}
		o, err := DecodeObjectDatagram(payload)
		if err != nil {
			s.fail(err)
			return Object{}, err
		}
		return o, nil
	}
}

func readStreamVarint(r io.Reader) (uint64, error) {
	var first [1]byte
	if _, err := io.ReadFull(r, first[:]); err != nil {
		return 0, err
	}
	n := vi64Width(first[0])
	var scratch [9]byte
	b := scratch[:n]
	b[0] = first[0]
	if n > 1 {
		if _, err := io.ReadFull(r, b[1:]); err != nil {
			return 0, err
		}
	}
	off := 0
	return readVarint(b, &off)
}

func readStreamMessage(r io.Reader) (Message, error) {
	typ, err := readStreamVarint(r)
	if err != nil {
		return Message{}, err
	}
	return readStreamMessageBody(r, typ)
}

func readStreamMessageBody(r io.Reader, typ uint64) (Message, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return Message{}, err
	}
	n := int(length[0])<<8 | int(length[1])
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return Message{}, err
	}
	m := Message{Type: MessageType(typ), Body: body}
	if !knownMessageType(m.Type) {
		return Message{}, fmt.Errorf("%w: unknown message type %#x", ErrProtocol, typ)
	}
	return m, nil
}

func writeFull(w io.Writer, b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		n, err := w.Write(b)
		total += n
		b = b[n:]
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}
