package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/transport"
)

const (
	settingQPACKMaxTableCapacity = 0x01
	settingMaxFieldSectionSize   = 0x06
	settingQPACKBlockedStreams   = 0x07

	errStreamCreation       = 0x103
	errClosedCriticalStream = 0x104
	errFrameUnexpected      = 0x105
	errFrame                = 0x106
	errSettings             = 0x109
	errMissingSettings      = 0x10a
	errMessage              = 0x10e
	errDecompressionFailed  = 0x200
	errEncoderStream        = 0x201
	errDecoderStream        = 0x202
)

var errSettingsOrder = errors.New("http3: SETTINGS is not the first control-stream frame")

type neverIndexKey struct{}
type neverIndexSet map[string]struct{}

// Keep field names only. Multiple values may have been combined or reordered
// by net/http, so a single N bit protects every value of the same name.
func decodedNeverIndex(fields []qpack.HeaderField) neverIndexSet {
	var names neverIndexSet
	for _, f := range fields {
		if f.NeverIndex {
			if names == nil {
				names = make(neverIndexSet)
			}
			names[f.Name] = struct{}{}
		}
	}
	return names
}

func requestNeverIndex(req *http.Request) neverIndexSet {
	if req == nil {
		return nil
	}
	names, _ := req.Context().Value(neverIndexKey{}).(neverIndexSet)
	return names
}

// NeverIndexFields returns the lowercase field names protected by an incoming
// QPACK N bit or by WithNeverIndex. It does not include encoder defaults.
// Cloning a request with its context automatically preserves this metadata.
func NeverIndexFields(req *http.Request) []string {
	return slices.Sorted(maps.Keys(requestNeverIndex(req)))
}

func normalizedField(name string) (string, bool) {
	lower := strings.ToLower(name)
	return lower, len(name) == len(lower) && validFieldName(strings.TrimPrefix(lower, ":"))
}

// WithNeverIndex returns a shallow copy of req with additional field names
// that must use never-indexed literals. Names are case insensitive and can
// include pseudo-fields. No metadata is inserted into the HTTP header map.
func WithNeverIndex(req *http.Request, names ...string) (*http.Request, error) {
	if req == nil {
		return nil, errors.New("http3: nil request")
	}
	set := make(neverIndexSet, len(names))
	maps.Copy(set, requestNeverIndex(req))
	for _, field := range names {
		name, ok := normalizedField(field)
		if !ok {
			return nil, errors.New("http3: invalid QPACK NeverIndex name")
		}
		set[name] = struct{}{}
	}
	return req.WithContext(context.WithValue(req.Context(), neverIndexKey{}, set)), nil
}

func (names neverIndexSet) apply(fields []qpack.HeaderField) {
	if len(names) == 0 {
		return
	}
	for i, f := range fields {
		_, sensitive := names[f.Name]
		if !sensitive && f.Name == ":authority" {
			_, sensitive = names["host"]
		}
		fields[i].NeverIndex = f.NeverIndex || sensitive
	}
}

// ForwardNeverIndex preserves the QPACK N bits of an upstream response when
// forwarding its headers to another LQUIC endpoint. Call it with the original
// response body, before WriteHeader or Write. This does not copy the headers.
// Intermediaries must handle the returned error if either side is unsupported.
func ForwardNeverIndex(w http.ResponseWriter, resp *http.Response) error {
	if resp == nil {
		return errors.New("http3: nil upstream response")
	}
	body, ok := resp.Body.(*messageBody)
	if !ok || body == nil {
		return http.ErrNotSupported
	}
	for range 32 {
		switch writer := w.(type) {
		case *responseWriter:
			if writer.status != 0 {
				return errors.New("http3: response headers already sent")
			}
			if len(body.neverIndex) != 0 {
				if writer.neverIndex == nil {
					writer.neverIndex = make(neverIndexSet)
				}
				maps.Copy(writer.neverIndex, body.neverIndex)
			}
			return nil
		case interface{ Unwrap() http.ResponseWriter }:
			w = writer.Unwrap()
		default:
			return http.ErrNotSupported
		}
	}
	return http.ErrNotSupported
}

// QPACKConfig controls compression on one HTTP/3 connection. Set these
// options before serving or dialing. A nil configuration selects the defaults.
type QPACKConfig struct {
	// MaxTableCapacity is the dynamic table budget in bytes per direction.
	// Zero disables dynamic compression. The maximum is 4096 bytes.
	MaxTableCapacity uint64
	// MaxBlockedStreams is the maximum number of streams waiting for
	// inserts, per direction. Zero prohibits blocking. The maximum is 16.
	MaxBlockedStreams uint64
	// MaxFieldSectionSize bounds each decoded field section in either
	// direction, including 32 bytes per field. Zero selects 1 MiB, the maximum.
	MaxFieldSectionSize uint64
	// BlockedTimeout limits waiting for missing inserts. WriteTimeout bounds
	// startup and each write on either local QPACK stream. Zero selects 10s.
	BlockedTimeout, WriteTimeout time.Duration
	// NeverIndex names additional fields to always send with the QPACK N bit.
	// Names are case-insensitive. This supplements the built-in protections
	// for credentials, cookies and other sensitive fields.
	NeverIndex []string
}

// DefaultQPACKConfig returns a fresh copy of the defaults so callers can
// override just one field without inadvertently disabling dynamic compression.
func DefaultQPACKConfig() QPACKConfig {
	return QPACKConfig{
		MaxTableCapacity:    qpack.MaxTableCapacity,
		MaxBlockedStreams:   qpack.MaxBlockedStreams,
		MaxFieldSectionSize: qpack.MaxFieldSectionSize,
		BlockedTimeout:      10 * time.Second,
		WriteTimeout:        10 * time.Second,
	}
}

func (cfg *QPACKConfig) normalized() (QPACKConfig, error) {
	defaults := DefaultQPACKConfig()
	if cfg == nil {
		return defaults, nil
	}
	q := *cfg
	if q.MaxTableCapacity > defaults.MaxTableCapacity || q.MaxBlockedStreams > defaults.MaxBlockedStreams ||
		q.MaxFieldSectionSize > defaults.MaxFieldSectionSize || q.BlockedTimeout < 0 || q.WriteTimeout < 0 {
		return QPACKConfig{}, errors.New("http3: invalid QPACK limits")
	}
	if q.MaxFieldSectionSize == 0 {
		q.MaxFieldSectionSize = defaults.MaxFieldSectionSize
	}
	if q.BlockedTimeout == 0 {
		q.BlockedTimeout = defaults.BlockedTimeout
	}
	if q.WriteTimeout == 0 {
		q.WriteTimeout = defaults.WriteTimeout
	}
	q.NeverIndex = make([]string, len(cfg.NeverIndex))
	for i, name := range cfg.NeverIndex {
		name, ok := normalizedField(name)
		if !ok {
			return QPACKConfig{}, errors.New("http3: invalid QPACK NeverIndex name")
		}
		q.NeverIndex[i] = name
	}
	return q, nil
}

// Instruction writes use synchronous backpressure. A peer withholding
// credit must not pin every request on the connection indefinitely.
type criticalWriter struct {
	io.Writer
	timeout time.Duration
	expire  func()
}

func (w criticalWriter) Write(b []byte) (int, error) {
	timer := time.AfterFunc(w.timeout, w.expire)
	defer timer.Stop()
	return w.Writer.Write(b)
}

// Encoder instructions are optional. Prefer literals to queuing an
// incomplete insertion when a peer advertises a small receive window.
type encoderWriter struct {
	criticalWriter
	conn *transport.Connection
	id   uint64
}

func (w encoderWriter) AvailableCredit() uint64 {
	streams := w.conn.Streams()
	st, ok := streams.Get(w.id)
	if !ok {
		return 0
	}
	maxData, _, used := streams.SendUsage()
	maxStreamData, offset := streams.SendStreamLimit(w.id), st.SendOffset()
	if maxData <= used || maxStreamData <= offset {
		return 0
	}
	return min(maxData-used, maxStreamData-offset)
}

// Use the three unidirectional streams that HTTP/3 peers must allow
// (RFC 9114 §6.2). The stream type identifies each one regardless of order.
func startControl(ctx context.Context, conn *transport.Connection, wt *wtConn, srv *Server, t *Transport, authority string) (*peerControlState, error) {
	tlsState := conn.TLSConnectionState()
	if tlsState.NegotiatedProtocol != alpnH3 {
		return nil, errors.New("http3: TLS did not negotiate h3")
	}
	var config *QPACKConfig
	if srv != nil {
		config = srv.QPACK
	} else if t != nil {
		config = t.QPACK
	}
	cfg, err := config.normalized()
	if err != nil {
		return nil, err
	}
	expire := func() {
		_ = conn.CloseWithError(errExcessiveLoad, "HTTP/3 critical stream write timeout")
	}
	startup := time.AfterFunc(cfg.WriteTimeout, expire)
	defer startup.Stop()
	if tp, ok := conn.PeerTransportParameters(); !ok || tp.InitialMaxStreamsUni < 3 {
		err := errors.New("http3: peer must allow three unidirectional streams")
		_ = conn.CloseWithError(errStreamCreation, err.Error())
		return nil, err
	}
	open := func(typ uint64) (*transport.Stream, error) {
		stream, err := conn.OpenUniStreamSync(ctx)
		if err != nil {
			return nil, err
		}
		if err = stream.SetPriority(0, false); err != nil {
			return nil, err
		}
		return stream, writeVarint(stream, typ)
	}
	control, err := open(streamControl)
	if err != nil {
		return nil, err
	}
	if wt != nil && !wt.local.valid() {
		return nil, errors.New("http3: invalid WebTransport limits")
	}
	if err = writeFrame(control, frameSettings, h3Settings(wt, srv != nil, cfg, conn.DatagramsEnabled())); err != nil {
		return nil, err
	}
	if srv != nil {
		if err = srv.writeOrigins(control); err != nil {
			return nil, err
		}
	}
	encoder, err := open(streamQPACKEncoder)
	if err != nil {
		return nil, err
	}
	decoder, err := open(streamQPACKDecoder)
	if err != nil {
		return nil, err
	}
	writer := criticalWriter{decoder, cfg.WriteTimeout, expire}
	var feedback io.Writer = writer
	if cfg.MaxTableCapacity > 0 {
		// Batch section acknowledgments for at most one millisecond.
		// Insert count increments, cancellation and a full batch flush sooner.
		feedback = &feedbackQueue{wake: make(chan struct{}, 1), try: decoder.TryWrite, delay: min(time.Millisecond, cfg.WriteTimeout/8)}
	}
	state := &peerControlState{tlsState: tlsState,
		conn: conn, ready: make(chan struct{}), webtransport: wt, control: control, server: srv, clientPool: t, isClient: t != nil, authority: authority,
		encoder: qpack.NewEncoderWithLimits(encoderWriter{criticalWriter{encoder, cfg.WriteTimeout, expire}, conn, encoder.ID()}, cfg.MaxTableCapacity, cfg.MaxBlockedStreams, cfg.MaxFieldSectionSize, cfg.NeverIndex),
		decoder: qpack.NewDecoderWithLimits(feedback, cfg.MaxTableCapacity, cfg.MaxBlockedStreams, cfg.MaxFieldSectionSize, cfg.BlockedTimeout),
	}
	if wt != nil {
		wt.peer = state
	}
	state.startDatagrams()
	if t != nil && t.OnPush != nil {
		state.onPush = t.OnPush
		state.push.allowed = true
		state.push.maxID = clientPushAllowance - 1
		if err = state.sendID(frameMaxPushID, state.push.maxID); err != nil {
			return nil, err
		}
	}
	if q, ok := feedback.(*feedbackQueue); ok {
		go func() {
			if err := q.run(conn.Done(), writer); err != nil {
				state.fail(errClosedCriticalStream, err)
			}
		}()
	}
	go state.acceptStreams()
	go func() { <-conn.Done(); state.decoder.Close() }()
	state.watchCriticalStreams(encoder, decoder)
	return state, nil
}

func (p *peerControlState) fail(code uint64, err error) {
	_ = p.conn.CloseWithError(code, err.Error())
	p.complete(err)
}

func (p *peerControlState) handleQPACKStream(stream *transport.Stream, typ uint64) {
	p.mu.Lock()
	seen := &p.encoderSeen
	if typ == streamQPACKDecoder {
		seen = &p.decoderSeen
	}
	duplicate := *seen
	*seen = true
	p.mu.Unlock()
	if duplicate {
		p.fail(errStreamCreation, fmt.Errorf("http3: duplicate QPACK stream type %d", typ))
		return
	}
	var err error
	code := uint64(errEncoderStream)
	if typ == streamQPACKEncoder {
		err = p.decoder.ConsumeEncoder(stream)
	} else {
		code = errDecoderStream
		err = p.encoder.ConsumeDecoder(stream)
	}
	if criticalClosed(err) || errors.Is(err, qpack.ErrFeedback) {
		code = errClosedCriticalStream
	}
	p.fail(code, fmt.Errorf("http3: QPACK stream type %d: %w", typ, err))
}

func criticalClosed(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, streams.ErrStreamReset)
}

func (p *peerControlState) encodeFields(stream *transport.Stream, fields []qpack.HeaderField) ([]byte, error) {
	p.mu.Lock()
	limit, ok := p.settings[settingMaxFieldSectionSize]
	p.mu.Unlock()
	if !ok {
		limit = qpack.MaxFieldSectionSize
	}
	block, err := p.encoder.Encode(stream.ID(), fields, limit)
	if err != nil {
		if !errors.Is(err, qpack.ErrFieldSectionSize) {
			p.fail(errClosedCriticalStream, err)
		}
		return nil, err
	}
	return block, nil
}

func (p *peerControlState) writeFields(stream *transport.Stream, fields []qpack.HeaderField) error {
	block, err := p.encodeFields(stream, fields)
	if err != nil {
		return err
	}
	return writeFrame(stream, frameHeaders, block)
}

func (p *peerControlState) fieldError(stream *transport.Stream, err error) error {
	switch {
	case errors.Is(err, qpack.ErrTruncatedFrame):
		return p.frameError(io.ErrUnexpectedEOF)
	case errors.Is(err, qpack.ErrFeedback):
		p.fail(errClosedCriticalStream, err)
	case errors.Is(err, qpack.ErrValueTooLarge), errors.Is(err, qpack.ErrBlockedTimeout):
		// RFC 9204 §7.4 specifies a stream error for values outside the
		// decoding range. A local wait timeout also affects only this stream.
		code := uint64(errDecompressionFailed)
		if errors.Is(err, qpack.ErrBlockedTimeout) {
			code = errRequestCanceled
		}
		_ = stream.CancelRead(code)
		if stream.ID()%4 == 0 {
			_ = stream.CancelWrite(code)
		}
	case errors.Is(err, qpack.ErrCanceled), errors.Is(err, qpack.ErrFieldSectionSize),
		errors.Is(err, streams.ErrStreamReset), errors.Is(err, streams.ErrStreamClosed):
		// The caller abandons this message and sends Stream Cancellation.
	default:
		p.fail(errDecompressionFailed, fmt.Errorf("http3: invalid QPACK field section: %w", err))
	}
	return err
}

func (p *peerControlState) abandon(stream *transport.Stream) {
	_ = stream.CancelRead(errMessage)
	if err := p.decoder.Cancel(stream.ID()); err != nil {
		p.fail(errClosedCriticalStream, err)
	}
}
