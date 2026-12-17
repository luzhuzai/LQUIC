package http3

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/dunglas/httpsfv"
	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/webtransport"
)

const (
	wtBidiStreamType             uint64 = 0x41
	wtUniStreamType              uint64 = 0x54
	settingEnableConnectProtocol uint64 = 0x8
	settingH3Datagram            uint64 = 0x33
	settingWebTransport          uint64 = 0x2c7cf000 // draft-ietf-webtrans-http3-16
	settingWebTransport17        uint64 = 0x20b8933b // draft-ietf-webtrans-http3-17
	settingWTInitialMaxData      uint64 = 0x2b61
	settingWTMaxStreamsBidi      uint64 = 0x2b65
	settingWTMaxStreamsUni       uint64 = 0x2b64
)

func wtSettings(wt *wtConn, server bool) []byte {
	return h3Settings(wt, server, DefaultQPACKConfig(), wt != nil)
}

func h3Settings(wt *wtConn, server bool, q QPACKConfig, datagrams bool) []byte {
	var payload []byte
	add := func(id, value uint64) {
		payload, _ = appendHTTP3Varint(payload, id)
		payload, _ = appendHTTP3Varint(payload, value)
	}
	add(0x21, 0) // RFC 9114 §7.2.4.1 exercises handling of unknown settings.
	add(settingQPACKMaxTableCapacity, q.MaxTableCapacity)
	add(settingQPACKBlockedStreams, q.MaxBlockedStreams)
	add(settingMaxFieldSectionSize, q.MaxFieldSectionSize)
	if server {
		add(settingEnableConnectProtocol, 1)
	}
	if datagrams {
		add(settingH3Datagram, 1)
	}
	if wt != nil && datagrams {
		add(settingWebTransport, 1)
		add(settingWebTransport17, 1)
		add(settingWTInitialMaxData, wt.local[wtData])
		add(settingWTMaxStreamsBidi, wt.local[wtBidi])
		add(settingWTMaxStreamsUni, wt.local[wtUni])
	}
	return payload
}

func wtQUICConfig(config *lquic.QUICConfig) *lquic.QUICConfig {
	cfg := lquic.NormalizeQUICConfig(config)
	if cfg.EnableDatagrams {
		cfg.EnableReliableStreamReset = true
	}
	return cfg
}

func (p *peerControlState) supportsWebTransport() bool {
	tp, ok := p.conn.PeerTransportParameters()
	return p.webtransport != nil && p.datagrams != nil && ok && tp.MaxDatagramFrameSize > 0 && p.conn.SupportsReliableStreamReset() &&
		(!p.isClient || p.getSetting(settingEnableConnectProtocol) == 1) &&
		p.getSetting(settingH3Datagram) == 1 && (p.getSetting(settingWebTransport17) == 1 || p.getSetting(settingWebTransport) == 1)
}

func sameAuthority(a, b string) bool {
	norm := func(host string) string {
		return strings.TrimSuffix(strings.ToLower(host), ":443")
	}
	return norm(a) == norm(b)
}

func (s *Server) permitsOrigin(r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) > 1 {
		return false
	}
	if s.CheckOrigin != nil {
		return s.CheckOrigin(r)
	}
	if len(values) == 0 {
		return true
	}
	u, err := url.Parse(values[0])
	return err == nil && u.Scheme == "https" && u.User == nil && u.Hostname() != "" && !strings.ContainsAny(values[0], "?#") && u.Path == "" && sameAuthority(r.Host, u.Host)
}

func validProtocol(req, resp http.Header, required bool) bool {
	values := resp.Values("WT-Protocol")
	if len(values) == 0 {
		return !required
	}
	selected, err := httpsfv.UnmarshalItem(values)
	protocol, ok := selected.Value.(string)
	if len(values) != 1 || err != nil || !ok {
		return false
	}
	options, err := httpsfv.UnmarshalList(req.Values("WT-Available-Protocols"))
	if err != nil {
		return false
	}
	found := false
	for _, v := range options {
		item, ok := v.(httpsfv.Item)
		if !ok {
			return false
		}
		name, ok := item.Value.(string)
		if !ok {
			return false
		}
		found = found || name == protocol
	}
	return found
}

func isWebTransportRequest(req *http.Request) bool {
	return req.Method == http.MethodConnect && ConnectProtocol(req) == "webtransport-h3"
}

// DialWebTransport opens a new session using an extended CONNECT over the
// origin's pooled HTTP/3 connection. The context bounds the handshake only.
func (t *Transport) DialWebTransport(ctx context.Context, req *http.Request) (*webtransport.Session, *http.Response, error) {
	if req == nil {
		return nil, nil, errors.New("http3: WebTransport request URL is required")
	}
	if req.Body != nil {
		defer req.Body.Close()
	}
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.Host == "" {
		return nil, nil, errors.New("http3: WebTransport requires an https URL with a host")
	}
	if t.QUICConfig == nil || !t.QUICConfig.EnableDatagrams {
		return nil, nil, errors.New("http3: WebTransport requires QUIC DATAGRAM to be enabled")
	}
	request := req.Clone(ctx)
	request.Method = http.MethodConnect
	request.Host = request.URL.Host
	cc, err := t.acquire(request)
	if err != nil {
		return nil, nil, err
	}
	peer := cc.peer
	if !peer.supportsWebTransport() {
		t.release(cc)
		return nil, nil, errors.New("http3: WebTransport requires H3_DATAGRAM, CONNECT and RESET_STREAM_AT")
	}
	r, err := peer.openRequest(ctx)
	if err != nil {
		t.release(cc)
		return nil, nil, err
	}
	defer r.done()
	stream := r.stream
	link, err := peer.webtransport.register(stream.ID(), stream, func() { t.release(cc) })
	if err != nil {
		rejectWTStream(stream, errRequestCanceled)
		t.release(cc)
		return nil, nil, err
	}
	stop := context.AfterFunc(r.ctx, func() {
		_ = stream.CancelRead(errRequestCanceled)
		_ = stream.CancelWrite(errRequestCanceled)
		link.abort()
	})
	defer stop()
	if err = peer.writeWebTransportRequest(stream, request); err != nil {
		link.abort()
		return nil, nil, r.result(err)
	}
	r.startHeaderTimer(t.ResponseHeaderTimeout)
	response, err := peer.readResponse(stream, request)
	if err = r.result(err); err != nil {
		peer.abandon(stream)
		link.abort()
		return nil, nil, err
	}
	response.Body = http.NoBody
	if response.StatusCode == http.StatusMisdirectedRequest {
		t.misdirected(cc, req.URL.Host)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		link.abort()
		return nil, response, fmt.Errorf("http3: WebTransport CONNECT rejected with status %d", response.StatusCode)
	}
	if !validProtocol(request.Header, response.Header, t.RequireWebTransportProtocol) {
		link.fail(webtransport.ALPNErrorCode)
		return nil, response, errors.New("http3: WebTransport application protocol negotiation failed")
	}
	if !stop() {
		link.abort()
		return nil, response, context.Cause(r.ctx)
	}
	session, err := link.session()
	if err != nil {
		link.abort()
		return nil, response, err
	}
	link.markHeadersReady()
	return session, response, nil
}

func acceptClientWebTransportStreams(conn *transport.Connection, wt *wtConn) {
	for {
		stream, err := conn.AcceptStream(context.Background())
		if err != nil {
			return
		}
		go func(stream *transport.Stream) {
			typ, e := readVarint(stream)
			if e != nil {
				_ = stream.Close()
				return
			}
			select {
			case <-wt.peer.ready:
			case <-conn.Done():
				return
			}
			if typ != wtBidiStreamType || !wt.peer.supportsWebTransport() {
				wt.peer.fail(errStreamCreation, errors.New("http3: unexpected server-initiated bidirectional stream"))
				return
			}
			sessionID, e := readVarint(stream)
			if e != nil {
				_ = stream.Close()
				return
			}
			prefix, _ := appendHTTP3Varint(nil, typ)
			prefix, _ = appendHTTP3Varint(prefix, sessionID)
			wt.routeStream(stream, false, prefix, sessionID)
		}(stream)
	}
}

func (p *peerControlState) writeWebTransportRequest(w *transport.Stream, req *http.Request) error {
	return p.writeRequest(w, req.WithContext(context.WithValue(req.Context(), connectProtocolKey{}, "webtransport-h3")))
}
