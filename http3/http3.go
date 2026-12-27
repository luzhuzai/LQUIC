// Package http3 implements an HTTP/3 client and server on top of
// LQUIC's native QUIC streams and connection-scoped RFC 9204 QPACK codec.
package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/server"
	"github.com/luzhuzai/LQUIC/webtransport"
	"golang.org/x/net/http/httpguts"
)

const (
	alpnH3                     = "h3"
	frameData                  = 0x0
	frameHeaders               = 0x1
	frameSettings              = 0x4
	framePriorityUpdateRequest = 0xf0700
	framePriorityUpdatePush    = 0xf0701
	frameOrigin                = 0xc
	streamControl              = 0x0
	streamPush                 = 0x1
	streamQPACKEncoder         = 0x2
	streamQPACKDecoder         = 0x3
)

var ErrUnsupported = errors.New("http3: unsupported feature")

// Server serves HTTP requests over native LQUIC connections.
type Server struct {
	Handler http.Handler
	// QPACK configures compression and field section limits. Nil selects defaults.
	QPACK *QPACKConfig
	// Origins advertises additional HTTPS origins on the control stream (RFC 9412).
	// Nil omits the frame. An empty slice sends an empty ORIGIN frame.
	Origins []string
	// DatagramProtocols names extended CONNECT protocols handled by
	// ConnectHandler that explicitly support RFC 9297 HTTP Datagrams.
	DatagramProtocols []string
	// SettingsTimeout bounds receipt of peer SETTINGS after local setup.
	// ReadHeaderTimeout bounds receipt of each request's initial header block.
	// Zero uses 10 seconds for each. Negative durations disable that timeout.
	SettingsTimeout, ReadHeaderTimeout time.Duration
	// ReadBodyTimeout and WriteTimeout run from handler dispatch. Nonpositive
	// values disable them. ResponseController can refresh either deadline.
	ReadBodyTimeout, WriteTimeout time.Duration
	// MaxConcurrentRequests bounds outstanding requests across connections,
	// including incomplete headers. Zero leaves the limit to QUIC stream credit.
	MaxConcurrentRequests int
	// ConnectHandler serves standard and extended CONNECT tunnels. When
	// nil, the server replies 501. WebTransport uses Handler independently.
	ConnectHandler     http.Handler
	TLSConfig          *tls.Config
	QUICConfig         *lquic.QUICConfig
	WebTransportLimits *WebTransportLimits
	// CheckOrigin overrides the same-origin policy for WebTransport. Without
	// a callback, missing Origin is allowed for non-browser clients.
	CheckOrigin        func(*http.Request) bool
	mu                 sync.Mutex
	endpoint           *server.Server
	closed             bool
	stopAccept         context.CancelFunc
	peers              map[*peerControlState]uint64
	active, peak       int
	admitted, rejected uint64
}

// Transport multiplexes HTTP/3 requests over one native QUIC connection per
// origin. Configure it before the first request. It is safe for concurrent use.
type Transport struct {
	// QPACK configures compression and field section limits. Nil selects defaults.
	QPACK *QPACKConfig
	// ExpectContinueTimeout defaults to one second. Negative disables waiting.
	ExpectContinueTimeout time.Duration
	// ResponseHeaderTimeout starts after the request is sent (after headers
	// for CONNECT). Zero disables this timeout.
	ResponseHeaderTimeout time.Duration
	// MaxIdleConns defaults to 100. Negative disables idle pooling.
	MaxIdleConns int
	// IdleConnTimeout defaults to 90s. Negative disables this timer only.
	IdleConnTimeout    time.Duration
	TLSClientConfig    *tls.Config
	QUICConfig         *lquic.QUICConfig
	WebTransportLimits *WebTransportLimits
	// RequireWebTransportProtocol rejects sessions without a matching WT-Protocol.
	RequireWebTransportProtocol bool
	// OnPush opts in to server push. Called concurrently on independent pushes.
	OnPush PushHandler
	mu     sync.Mutex
	closed bool
	pool   map[string]*clientConn
	conns  map[*clientConn]struct{}
	idle   idleConns
}

func ConfigureTLSConfig(config *tls.Config) *tls.Config {
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	config.NextProtos = []string{alpnH3}
	return config
}

func NewServer(handler http.Handler, tlsConfig *tls.Config, quicConfig *lquic.QUICConfig) *Server {
	if handler == nil {
		handler = http.DefaultServeMux
	}
	return &Server{Handler: handler, TLSConfig: ConfigureTLSConfig(tlsConfig), QUICConfig: quicConfig}
}

func NewTransport(tlsConfig *tls.Config, quicConfig *lquic.QUICConfig) *Transport {
	return &Transport{TLSClientConfig: ConfigureTLSConfig(tlsConfig), QUICConfig: quicConfig}
}

func NewHTTPClient(tlsConfig *tls.Config, quicConfig *lquic.QUICConfig) *http.Client {
	return &http.Client{Transport: NewTransport(tlsConfig, quicConfig)}
}

// ListenAndServe binds addr, accepts native QUIC connections, and serves HTTP/3.
func (s *Server) ListenAndServe(addr string) error {
	if err := s.validate(); err != nil {
		return err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return errors.New("http3: server is closed")
	}
	if s.endpoint != nil {
		s.mu.Unlock()
		return errors.New("http3: server already started")
	}
	ep, err := server.New(server.Config{Addr: addr, TLSConfig: s.TLSConfig, QUICConfig: wtQUICConfig(s.QUICConfig)})
	if err != nil {
		s.mu.Unlock()
		return err
	}
	if err = ep.Start(); err != nil {
		s.mu.Unlock()
		return err
	}
	s.endpoint = ep
	s.mu.Unlock()
	return s.Serve(ep)
}

// Serve handles connections from an already-started LQUIC server endpoint.
func (s *Server) Serve(ep *server.Server) error {
	if err := s.validate(); err != nil {
		return err
	}
	if ep == nil {
		return errors.New("http3: nil LQUIC server")
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return http.ErrServerClosed
	}
	if s.stopAccept != nil || s.endpoint != nil && s.endpoint != ep {
		s.mu.Unlock()
		return errors.New("http3: server already started")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.endpoint = ep
	s.stopAccept = cancel
	s.peers = make(map[*peerControlState]uint64)
	s.mu.Unlock()
	for {
		conn, err := ep.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return http.ErrServerClosed
			}
			return err
		}
		go s.serveConn(conn)
	}
}

func (s *Server) serveConn(conn *transport.Connection) {
	ctx := context.Background()
	if err := lquic.AwaitHandshake(ctx, conn); err != nil {
		conn.Close(err)
		return
	}
	var wt *wtConn
	if s.QUICConfig != nil && s.QUICConfig.EnableDatagrams && conn.DatagramsEnabled() && conn.SupportsReliableStreamReset() {
		wt = newWTConn(conn, s.WebTransportLimits)
	}
	peerControl, err := startControl(ctx, conn, wt, s, nil, "")
	if err != nil {
		_ = conn.CloseWithError(errStreamCreation, err.Error())
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = conn.CloseWithError(errNoError, "HTTP/3 server shutting down")
		return
	}
	s.peers[peerControl] = 0
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.peers, peerControl); s.mu.Unlock() }()
	if !peerControl.awaitSettings(s.SettingsTimeout) {
		return
	}
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		go s.serveIncomingStream(stream, wt, peerControl)
	}
}

func (s *Server) serveIncomingStream(stream *transport.Stream, wt *wtConn, peer *peerControlState) {
	deadline := s.headerDeadline(stream)
	defer deadline.stop()
	// A WebTransport data stream is part of an admitted session, even
	// during graceful shutdown. Other streams consume a request slot.
	if wt == nil {
		if !s.beginRequest(peer, stream.ID()) {
			peer.rejectRequest(stream)
			return
		}
		defer s.endRequest()
	}
	typ, err := transport.ReadVarInt(stream)
	if err != nil {
		if !deadline.stop() {
			_ = peer.decoder.Cancel(stream.ID())
		} else if errors.Is(err, io.ErrUnexpectedEOF) {
			peer.frameError(err)
		} else {
			peer.rejectHeaders(stream, err)
		}
		return
	}
	if typ == wtBidiStreamType && wt != nil && peer.supportsWebTransport() {
		sessionID, e := transport.ReadVarInt(stream)
		if !deadline.stop() {
			return
		}
		if e != nil {
			rejectWTStream(stream, errRequestIncomplete)
			return
		}
		prefix, _ := appendHTTP3Varint(nil, typ)
		prefix, _ = appendHTTP3Varint(prefix, sessionID)
		wt.routeStream(stream, false, prefix, sessionID)
		return
	}
	if wt != nil {
		if !s.beginRequest(peer, stream.ID()) {
			peer.rejectRequest(stream)
			return
		}
		defer s.endRequest()
	}
	var scratch [8]qpack.HeaderField
	fields, err := peer.readHeaders(stream, &typ, scratch[:])
	if !deadline.stop() {
		_ = peer.decoder.Cancel(stream.ID())
		return
	}
	if err != nil {
		peer.rejectHeaders(stream, err)
		return
	}
	req, err := decodeRequest(fields)
	if err != nil {
		peer.rejectHeaders(stream, err)
		return
	}
	priority := ParsePriority(req.Header.Values("Priority"))
	if priority != (Priority{Urgency: 3}) {
		stream.SetInitialPriority(transport.StreamPriority(priority))
	}
	peer.setRequestMetadata(req, stream)
	if isWebTransportRequest(req) {
		s.serveWebTransportConnect(stream, req, wt, peer)
		return
	}
	req = s.datagramRequest(peer, req)
	defer peer.trackHTTP(req, stream)()
	if req.Method == http.MethodConnect && s.ConnectHandler == nil {
		_ = peer.writeResponseHeaders(stream, nil, http.StatusNotImplemented)
		_ = stream.Close()
		_ = stream.CancelRead(errNoError)
		return
	}
	// A handler may retain the request after it returns. Attach the read
	// deadline to the request body, so that keeping it does not pin the
	// response writer, its headers and the write deadline.
	body := new(struct {
		messageBody
		readDeadline handlerDeadline
	})
	body.messageBody = messageBody{peer: peer, stream: stream, trailers: req.Trailer, expected: req.ContentLength, tunnel: req.Method == http.MethodConnect, deadline: &body.readDeadline}
	req.Body = &body.messageBody
	s.runHandler(stream, req, peer, false)
}

func (s *Server) serveWebTransportConnect(stream *transport.Stream, req *http.Request, wt *wtConn, peer *peerControlState) {
	reject := func(code int) {
		if wt != nil {
			wt.unregister(stream.ID())
		}
		_ = peer.writeResponseHeaders(stream, nil, code)
		_ = stream.Close()
		_ = stream.CancelRead(errNoError)
	}
	if !peer.supportsWebTransport() {
		if wt != nil {
			wt.unregister(stream.ID())
		}
		rejectWTStream(stream, errMessage)
		return
	}
	if stream.WasEarlyData() {
		reject(http.StatusTooEarly)
		return
	}
	if !s.permitsOrigin(req) {
		reject(http.StatusForbidden)
		return
	}
	link, err := wt.register(stream.ID(), stream, nil)
	if err != nil {
		peer.rejectRequest(stream)
		return
	}
	session, err := link.session()
	if err != nil {
		link.abort()
		return
	}
	sessionCtx, cancel := context.WithCancel(req.Context())
	defer cancel()
	req = req.WithContext(webtransport.ContextWithSession(sessionCtx, session))
	recorder := &responseRecorder{header: make(http.Header), status: http.StatusOK, ready: make(chan struct{})}
	offeredProtocols := http.Header{"Wt-Available-Protocols": append([]string(nil), req.Header.Values("WT-Available-Protocols")...)}
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		defer func() {
			if recover() != nil {
				if recorder.wroteHeader {
					link.fail(errInternal)
				} else {
					recorder.WriteHeader(http.StatusInternalServerError)
				}
			}
			recorder.signalReady()
		}()
		s.handler().ServeHTTP(recorder, req)
	}()
	select {
	case <-recorder.ready:
	case <-stream.ReadAborted():
		link.abort()
		return
	case <-peer.conn.Done():
		link.abort()
		return
	}
	status := recorder.status
	if status < 200 || status > 599 {
		status = http.StatusInternalServerError
	}
	if status < 300 && !validProtocol(offeredProtocols, recorder.snapshot, false) {
		status = http.StatusInternalServerError
	}
	if status < 300 {
		recorder.snapshot = tunnelHeaders(recorder.snapshot)
	}
	if err = peer.writeResponseHeaders(stream, recorder.snapshot, status); err != nil {
		link.abort()
		return
	}
	if status >= 300 {
		link.finish(webtransport.SessionCloseInfo{})
		return
	}
	link.markHeadersReady()
	select {
	case <-handlerDone:
		_ = session.Close()
	case <-session.Done():
		cancel()
	}
}

func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	if s.stopAccept != nil {
		s.stopAccept()
	}
	ep := s.endpoint
	s.mu.Unlock()
	if ep != nil {
		return ep.Close()
	}
	return nil
}

type peerControlState struct {
	requestPath              atomic.Pointer[requestPath]
	tlsState                 tls.ConnectionState
	conn                     *transport.Connection
	ready                    chan struct{}
	mu                       sync.Mutex
	settingsErr              error
	controlSeen              bool
	control                  *transport.Stream
	controlMu                sync.Mutex
	server                   *Server
	clientPool               *Transport
	onPush                   PushHandler
	authority                string
	isClient                 bool
	push                     pushState
	requests                 clientRequests
	origins                  map[string]struct{}
	goAway                   bool
	goAwayID                 uint64
	encoderSeen, decoderSeen bool
	encoder                  *qpack.Encoder
	decoder                  *qpack.Decoder
	settings                 map[uint64]uint64
	webtransport             *wtConn
	datagrams                *datagramRouter
	readyOnce                sync.Once
}

func (p *peerControlState) getSetting(id uint64) uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.settings[id]
}

func (p *peerControlState) getError() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.settingsErr
}

func (p *peerControlState) complete(err error) {
	p.readyOnce.Do(func() {
		p.mu.Lock()
		p.settingsErr = err
		p.mu.Unlock()
		close(p.ready)
	})
}

// Accept uni streams independently: a QPACK stream can stay open for the
// lifetime of the connection, so reading it inline must not delay the control
// stream or SETTINGS processing.
func (p *peerControlState) acceptStreams() {
	for {
		stream, err := p.conn.AcceptUniStream(context.Background())
		if err != nil {
			p.complete(err)
			return
		}
		go p.handleUniStream(stream)
	}
}

func (p *peerControlState) handleUniStream(stream *transport.Stream) {
	typ, err := readVarint(stream)
	if err != nil {
		return
	}
	switch typ {
	case streamControl:
		p.mu.Lock()
		duplicate := p.controlSeen
		p.controlSeen = true
		p.mu.Unlock()
		if duplicate {
			p.fail(errStreamCreation, errors.New("http3: duplicate control stream"))
			return
		}
		settings, err := readSettings(stream)
		if err != nil {
			p.fail(settingsErrorCode(err), err)
			return
		}
		if settings[settingH3Datagram] == 1 {
			if tp, ok := p.conn.PeerTransportParameters(); !ok || tp.MaxDatagramFrameSize == 0 {
				p.fail(errSettings, errors.New("http3: H3_DATAGRAM without QUIC DATAGRAM support"))
				return
			}
		}
		if err = p.encoder.Configure(settings[settingQPACKMaxTableCapacity], settings[settingQPACKBlockedStreams]); err != nil {
			p.fail(errClosedCriticalStream, err)
			return
		}
		p.mu.Lock()
		p.settings = settings
		p.mu.Unlock()
		p.complete(nil)
		p.readControlFrames(stream)
	case wtUniStreamType:
		<-p.ready
		if p.getError() != nil || !p.supportsWebTransport() {
			_ = stream.CancelRead(errStreamCreation)
			return
		}
		sessionID, e := readVarint(stream)
		if e != nil {
			_ = stream.CancelRead(errStreamCreation)
			return
		}
		prefix, _ := appendHTTP3Varint(nil, wtUniStreamType)
		prefix, _ = appendHTTP3Varint(prefix, sessionID)
		p.webtransport.routeStream(stream, true, prefix, sessionID)
	case streamQPACKEncoder, streamQPACKDecoder:
		p.handleQPACKStream(stream, typ)
	case streamPush:
		p.acceptPush(stream)
	default:
		// RFC 9114 §6.2 permits stopping an unknown stream immediately.
		_ = stream.CancelRead(errStreamCreation)
	}
}

type responseRecorder struct {
	header      http.Header
	status      int
	wroteHeader bool
	ready       chan struct{}
	readyOnce   sync.Once
	snapshot    http.Header
}

func (w *responseRecorder) Header() http.Header { return w.header }
func (w *responseRecorder) WriteHeader(status int) {
	if !w.wroteHeader {
		w.status = status
		w.wroteHeader = true
		w.signalReady()
	}
}

func (w *responseRecorder) signalReady() {
	if w.ready != nil {
		w.readyOnce.Do(func() { w.snapshot = w.header.Clone(); close(w.ready) })
	}
}
func (w *responseRecorder) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.WriteHeader(http.StatusOK)
	}
	return 0, http.ErrBodyNotAllowed
}

func (p *peerControlState) writeRequest(w *transport.Stream, req *http.Request) error {
	block, err := p.encodeRequest(w, req)
	if err != nil {
		return err
	}
	return writeFrame(w, frameHeaders, block)
}

func (p *peerControlState) encodeRequest(w *transport.Stream, req *http.Request) ([]byte, error) {
	if ConnectProtocol(req) != "" && p.getSetting(settingEnableConnectProtocol) != 1 {
		return nil, errors.New("http3: peer did not advertise extended CONNECT")
	}
	var scratch [12]qpack.HeaderField
	fields, err := requestFieldsInto(req, scratch[:0])
	if err != nil {
		return nil, err
	}
	return p.encodeFields(w, fields)
}

func requestFields(req *http.Request) ([]qpack.HeaderField, error) {
	return requestFieldsInto(req, nil)
}

func requestFieldsInto(req *http.Request, fields []qpack.HeaderField) ([]qpack.HeaderField, error) {
	protocol := ConnectProtocol(req)
	if err := checkCapsuleHeaders(req, req.Header, 0); err != nil {
		return nil, err
	}
	if protocol != "" && (req.Method != http.MethodConnect || !httpguts.ValidHeaderFieldName(protocol)) {
		return nil, errors.New("http3: :protocol requires CONNECT")
	}
	authority := req.Host
	if authority == "" {
		authority = req.URL.Host
	}
	authority, err := httpguts.PunycodeHostPort(authority)
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	if err != nil || !validAuthority(authority) || !httpguts.ValidHeaderFieldName(method) {
		return nil, errors.New("http3: invalid authority or method")
	}
	path := req.URL.RequestURI()
	if method == http.MethodOptions && req.URL.Path == "" && req.URL.Opaque == "" && path == "/" {
		path = "*"
	}
	if (method != http.MethodConnect || protocol != "") && !validPath(method, path) {
		return nil, errors.New("http3: invalid request path or query")
	}
	hasBody := req.Body != nil && req.Body != http.NoBody
	if req.ContentLength > 0 && !hasBody {
		return nil, http.ErrContentLength
	}
	if method == http.MethodConnect && len(req.Trailer) > 0 {
		return nil, errors.New("http3: CONNECT cannot carry trailers")
	}
	if method == http.MethodTrace && hasBody {
		return nil, errors.New("http3: TRACE cannot carry content")
	}
	if cap(fields) < 5+len(req.Header) {
		fields = make([]qpack.HeaderField, 0, 5+len(req.Header))
	}
	fields = fields[:4]
	fields[0] = qpack.HeaderField{Name: ":method", Value: method}
	fields[1] = qpack.HeaderField{Name: ":scheme", Value: "https"}
	fields[2] = qpack.HeaderField{Name: ":authority", Value: authority}
	fields[3] = qpack.HeaderField{Name: ":path", Value: path}
	if method == http.MethodConnect {
		if protocol == "" {
			if !validConnectAuthority(authority) {
				return nil, errors.New("http3: CONNECT authority must include host and port")
			}
			fields = []qpack.HeaderField{{Name: ":method", Value: method}, {Name: ":authority", Value: authority}}
		} else {
			fields = append(fields, qpack.HeaderField{Name: ":protocol", Value: protocol})
		}
	}
	var hasTrailer, hasContentType bool
	for name, values := range req.Header {
		lower := wireHeaderName(name)
		if lower == "" {
			return nil, fmt.Errorf("http3: invalid request field name %q", name)
		}
		if lower == "host" || lower == "content-length" {
			// The authority and length come exclusively from Request.Host,
			// URL.Host and Request.ContentLength, as for net/http.
			continue
		}
		if forbiddenLowerHeader(lower) && lower != "te" {
			return nil, fmt.Errorf("http3: forbidden connection-specific header %q", name)
		}
		if method == http.MethodTrace && (lower == "authorization" || lower == "cookie" || lower == "proxy-authorization") {
			return nil, errors.New("http3: sensitive field in TRACE request")
		}
		for _, value := range values {
			if !validValue(value) || lower == "te" && !isTrailersTE(value) {
				return nil, fmt.Errorf("http3: invalid value for header %q", name)
			}
			switch lower {
			case "trailer":
				if method == http.MethodConnect || !parseTrailerDeclaration(value, nil) {
					return nil, errors.New("http3: invalid request trailer declaration")
				}
				hasTrailer = true
			case "expect":
				if (!hasBody || method == http.MethodConnect) && httpguts.HeaderValuesContainsToken(values, "100-continue") {
					return nil, errors.New("http3: 100-continue requires request content")
				}
			case "content-type":
				hasContentType = value != ""
			}
			fields = append(fields, qpack.HeaderField{Name: lower, Value: value})
		}
	}
	if method == http.MethodOptions && hasBody && !hasContentType {
		return nil, errors.New("http3: OPTIONS content requires Content-Type")
	}
	if req.ContentLength > 0 && method != http.MethodConnect {
		fields = append(fields, qpack.HeaderField{Name: "content-length", Value: strconv.FormatInt(req.ContentLength, 10)})
	} else if !hasBody && (method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch) {
		fields = append(fields, qpack.HeaderField{Name: "content-length", Value: "0"})
	}
	if len(req.Trailer) > 0 {
		var declared []string
		for name := range req.Trailer {
			if !validTrailerName(name) {
				return nil, errors.New("http3: invalid request trailer")
			}
			declared = append(declared, strings.ToLower(name))
		}
		if !hasTrailer {
			fields = append(fields, qpack.HeaderField{Name: "trailer", Value: strings.Join(declared, ", ")})
		}
	}
	requestNeverIndex(req).apply(fields)
	return fields, nil
}

func (p *peerControlState) writeResponseHeaders(w *transport.Stream, header http.Header, status int) error {
	return p.writeMarkedResponse(w, header, status, nil)
}

func (p *peerControlState) writeMarkedResponse(w *transport.Stream, header http.Header, status int, names neverIndexSet) error {
	block, err := p.encodeResponse(w, header, status, names)
	if err != nil {
		return err
	}
	return writeFrame(w, frameHeaders, block)
}

// Store the first value of each header in one allocation. Cap each slice
// at one so appends by an application cannot overwrite a neighboring header.
type headerValues []string

func (v *headerValues) add(h http.Header, name, value string, remaining int) {
	v.addCanonical(h, http.CanonicalHeaderKey(name), value, remaining)
}

func (v *headerValues) addCanonical(h http.Header, key, value string, remaining int) {
	if values := h[key]; values != nil {
		h[key] = append(values, value)
		return
	}
	if len(*v) == 0 {
		*v = make([]string, remaining)
	}
	(*v)[0] = value
	h[key] = (*v)[:1:1]
	*v = (*v)[1:]
}

func decodeRequest(fields []qpack.HeaderField) (*http.Request, error) {
	// Track presence independently of value. An empty pseudo-field
	// still affects CONNECT semantics and cannot occur twice.
	const (
		hasMethod uint8 = 1 << iota
		hasScheme
		hasAuthority
		hasPath
		hasProtocol
	)
	var seen uint8
	var method, scheme, authority, path, protocol string
	header := make(http.Header)
	var values headerValues
	var host string
	var hostSeen, regularSeen bool
	for i, f := range fields {
		if !validValue(f.Value) {
			return nil, errors.New("http3: invalid request field value")
		}
		if strings.HasPrefix(f.Name, ":") {
			if regularSeen {
				return nil, errors.New("http3: pseudo-header after regular header")
			}
			var bit uint8
			switch f.Name {
			case ":method":
				method, bit = f.Value, hasMethod
			case ":scheme":
				scheme, bit = f.Value, hasScheme
			case ":authority":
				authority, bit = f.Value, hasAuthority
			case ":path":
				path, bit = f.Value, hasPath
			case ":protocol":
				protocol, bit = f.Value, hasProtocol
			default:
				return nil, errors.New("http3: unknown request pseudo-header")
			}
			if seen&bit != 0 {
				return nil, fmt.Errorf("http3: duplicate pseudo-header %q", f.Name)
			}
			seen |= bit
			continue
		}
		regularSeen = true
		if key := commonCanonicalNames[f.Name]; key != "" {
			values.addCanonical(header, key, f.Value, len(fields)-i)
			continue
		}
		if isForbiddenHeader(f.Name) && !(f.Name == "te" && isTrailersTE(f.Value)) {
			return nil, fmt.Errorf("http3: forbidden connection-specific header %q", f.Name)
		}
		if !validFieldName(f.Name) {
			return nil, fmt.Errorf("http3: invalid header field %q", f.Name)
		}
		if f.Name == "host" {
			if hostSeen {
				return nil, errors.New("http3: multiple Host headers")
			}
			host, hostSeen = f.Value, true
			continue
		}
		values.add(header, f.Name, f.Value, len(fields)-i)
	}
	if seen&hasAuthority == 0 {
		if method == http.MethodConnect {
			return nil, errors.New("http3: CONNECT requires :authority")
		}
		authority = host
	}
	if hostSeen && host != authority {
		return nil, errors.New("http3: Host header does not match :authority")
	}
	if cookies := header["Cookie"]; len(cookies) > 1 {
		header.Set("Cookie", strings.Join(cookies, "; "))
	}
	if !httpguts.ValidHeaderFieldName(method) || !validAuthority(authority) {
		return nil, errors.New("http3: malformed method or authority")
	}
	extended := seen&hasProtocol != 0
	if extended && (method != http.MethodConnect || !httpguts.ValidHeaderFieldName(protocol)) {
		return nil, errors.New("http3: invalid :protocol")
	}
	var err error
	var u *url.URL
	if method == http.MethodConnect && !extended {
		if seen&(hasScheme|hasPath) != 0 || !validConnectAuthority(authority) {
			return nil, errors.New("http3: invalid standard CONNECT target")
		}
		path = authority
		u = new(url.URL)
	} else {
		if !strings.EqualFold(scheme, "https") || len(scheme) != len("https") || !validPath(method, path) {
			return nil, errors.New("http3: malformed scheme or path")
		}
		scheme = "https"
		u, err = url.ParseRequestURI(path)
		if err != nil {
			return nil, err
		}
	}
	u.Scheme, u.Host = scheme, authority
	req := &http.Request{Method: method, URL: u, Host: authority, Header: header, Body: http.NoBody, RequestURI: path, Proto: "HTTP/3.0", ProtoMajor: 3}
	if protocol != "" {
		req = req.WithContext(context.WithValue(req.Context(), connectProtocolKey{}, protocol))
	}
	if method == http.MethodConnect && (header["Trailer"] != nil || header["Content-Length"] != nil) {
		return nil, errors.New("http3: CONNECT body metadata is forbidden")
	}
	if err = checkCanonicalCapsuleHeaders(req, req.Header, 0); err != nil {
		return nil, err
	}
	req.Trailer, err = declaredTrailers(req.Header)
	if err != nil {
		return nil, err
	}
	req.ContentLength, err = contentLength(req.Header)
	if err != nil {
		return nil, err
	}
	if method == http.MethodTrace {
		if req.ContentLength > 0 {
			return nil, errors.New("http3: TRACE cannot carry content")
		}
		req.ContentLength = 0
	}
	if names := decodedNeverIndex(fields); len(names) != 0 {
		req = req.WithContext(context.WithValue(req.Context(), neverIndexKey{}, names))
	}
	return req, nil
}

func decodeResponse(req *http.Request, fields []qpack.HeaderField) (*http.Response, error) {
	var err error
	status := 0
	var statusText string
	header := make(http.Header)
	var values headerValues
	regularSeen := false
	for i, f := range fields {
		if !validValue(f.Value) {
			return nil, errors.New("http3: invalid response field value")
		}
		if strings.HasPrefix(f.Name, ":") {
			if regularSeen || f.Name != ":status" || status != 0 || len(f.Value) != 3 || strings.Trim(f.Value, "0123456789") != "" {
				return nil, errors.New("http3: invalid or duplicate response pseudo-header")
			}
			statusText = f.Value
			status, err = strconv.Atoi(f.Value)
			if err != nil || !validStatus(status) {
				return nil, errors.New("http3: invalid :status")
			}
		} else {
			regularSeen = true
			if key := commonCanonicalNames[f.Name]; key != "" {
				values.addCanonical(header, key, f.Value, len(fields)-i)
				continue
			}
			if !validFieldName(f.Name) || forbiddenLowerHeader(f.Name) {
				return nil, fmt.Errorf("http3: invalid or forbidden response header %q", f.Name)
			}
			values.add(header, f.Name, f.Value, len(fields)-i)
		}
	}
	if status == 0 {
		return nil, errors.New("http3: missing or invalid :status")
	}
	if status == http.StatusOK {
		statusText = "200 OK"
	} else if phrase := http.StatusText(status); phrase != "" {
		statusText += " " + phrase
	}
	if err = checkCanonicalCapsuleHeaders(req, header, status); err != nil {
		return nil, err
	}
	if isTunnel(req, status) {
		// RFC 9110 Section 9.3.6: Content-Length never delimits a tunnel.
		header.Del("Content-Length")
		if len(header.Values("Trailer")) > 0 {
			return nil, errors.New("http3: successful CONNECT response cannot carry trailers")
		}
	}
	if cookies := header.Values("Cookie"); len(cookies) > 1 {
		header.Set("Cookie", strings.Join(cookies, "; "))
	}
	length, err := responseLength(header, status)
	if err != nil {
		return nil, err
	}
	trailers, err := declaredTrailers(header)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Status: statusText, Header: header, Body: http.NoBody, ContentLength: length, Trailer: trailers, Request: req, Proto: "HTTP/3.0", ProtoMajor: 3}, nil
}

func isForbiddenHeader(name string) bool {
	return forbiddenLowerHeader(strings.ToLower(name))
}

func forbiddenLowerHeader(name string) bool {
	switch name {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	case "te":
		return true
	default:
		return false
	}
}

func validFieldName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		}
		return false
	}
	return true
}

type earlyDataContextKey struct{}

// RequestWasEarlyData reports whether an HTTP request arrived in an accepted
// QUIC 0-RTT stream. It is available to application handlers and middleware.
func RequestWasEarlyData(r *http.Request) bool {
	if r == nil {
		return false
	}
	accepted, _ := r.Context().Value(earlyDataContextKey{}).(bool)
	return accepted
}

// RejectEarlyData returns a handler that refuses HTTP requests carried in
// accepted QUIC 0-RTT data. Applications can wrap handlers that perform
// non-idempotent operations with this helper.
func RejectEarlyData(next http.Handler) http.Handler {
	if next == nil {
		next = http.DefaultServeMux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if RequestWasEarlyData(r) {
			http.Error(w, "request received as early data; retry after handshake", http.StatusTooEarly)
			return
		}
		next.ServeHTTP(w, r)
	})
}

var _ http.RoundTripper = (*Transport)(nil)
