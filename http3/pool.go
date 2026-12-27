package http3

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"golang.org/x/net/http/httpguts"
)

type clientConn struct {
	key        string
	idle       *idleEntry
	timer      *time.Timer
	endpoint   *client.Client
	peer       *peerControlState
	ready      chan struct{}
	discarded  chan struct{} // closed when the pool explicitly evicts this entry
	err        error
	users      int // guarded by Transport.mu
	cancel     context.CancelFunc
	goAwaySent chan struct{} // guarded by Transport.mu
}

func (t *Transport) acquire(req *http.Request) (*clientConn, error) {
	return t.acquireFor(req, true)
}

// Share in-progress dials without tying their lifetime to one request.
// A canceled waiter detaches without affecting other users.
func (t *Transport) acquireFor(req *http.Request, waitSettings bool) (*clientConn, error) {
	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authority, err := httpguts.PunycodeHostPort(req.URL.Host)
	if err != nil || !validAuthority(authority) {
		return nil, errors.New("http3: invalid URL authority")
	}
	u := url.URL{Host: authority}
	host, port := u.Hostname(), u.Port()
	if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
		host = ip.String()
	}
	if port == "" {
		port = "443"
	}
	addr := net.JoinHostPort(host, port)
	key := strings.ToLower(addr)
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, errors.New("http3: transport closed")
	}
	if t.pool == nil {
		t.pool = make(map[string]*clientConn)
	}
	cc := t.pool[key]
	if cc != nil {
		select {
		case <-cc.ready:
			if cc.err != nil || cc.peer.closed() || cc.peer.draining() {
				cc = nil
			}
		default:
		}
	}
	if cc == nil {
		dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cc = &clientConn{key: key, ready: make(chan struct{}), discarded: make(chan struct{}), cancel: cancel}
		t.pool[key] = cc
		if t.conns == nil {
			t.conns = make(map[*clientConn]struct{})
		}
		t.conns[cc] = struct{}{}
		go t.dial(dialCtx, addr, host, cc)
	}
	t.removeIdleLocked(cc)
	cc.users++
	t.mu.Unlock()
	select {
	case <-cc.ready:
		err = cc.err
	case <-cc.discarded:
		err = net.ErrClosed
	case <-ctx.Done():
		err = ctx.Err()
	}
	// RFC 9114 §7.2.4.2 permits 1-RTT requests with defaults. Extended
	// CONNECT and WebTransport must first verify the peer's settings.
	if err == nil && waitSettings {
		select {
		case <-cc.peer.ready:
			err = cc.peer.getError()
		case <-ctx.Done():
			err = ctx.Err()
		case <-cc.peer.conn.Done():
			err = net.ErrClosed
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		t.release(cc)
		return nil, err
	}
	return cc, nil
}

func (t *Transport) dial(ctx context.Context, addr, host string, cc *clientConn) {
	tlsConfig := ConfigureTLSConfig(t.TLSClientConfig)
	if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}
	cl, err := client.New(client.Config{RemoteAddr: addr, TLSConfig: tlsConfig, QUICConfig: wtQUICConfig(t.QUICConfig)})
	var peer *peerControlState
	if err == nil {
		stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
		err = cl.ConnectContext(ctx)
		if err == nil {
			var conn *transport.Connection
			conn, err = cl.Conn()
			if err == nil {
				var wt *wtConn
				if t.QUICConfig != nil && t.QUICConfig.EnableDatagrams && conn.DatagramsEnabled() && conn.SupportsReliableStreamReset() {
					wt = newWTConn(conn, t.WebTransportLimits)
				}
				peer, err = startControl(ctx, conn, wt, nil, t, addr)
			}
		}
		if !stop() && err == nil {
			err = ctx.Err()
		}
	}
	cc.cancel()
	t.mu.Lock()
	if _, live := t.conns[cc]; !live && err == nil {
		err = net.ErrClosed
	}
	cc.endpoint, cc.peer, cc.err = cl, peer, err
	close(cc.ready)
	if err != nil {
		t.removeLocked(cc)
	}
	t.mu.Unlock()
	if err == nil {
		if wt := peer.webtransport; wt != nil {
			go acceptClientWebTransportStreams(peer.conn, wt)
		} else {
			go peer.watchServerStreams()
		}
		peer.awaitSettings(0)
		<-peer.conn.Done()
		peer.abortExchanges()
	}
	if endpoint := t.finishDial(cc); endpoint != nil {
		_ = endpoint.Close()
	}
}

// finishDial returns the socket only to its closing owner. After a successful
// dial, the party that removes cc from conns owns the final UDP flush.
// Explicit eviction removes it before CloseWithError signals Done. Racing
// that flush here could let Transport.Close return before CONNECTION_CLOSE
// reaches the socket. A failed or unpublished dial remains the dialer's.
func (t *Transport) finishDial(cc *clientConn) *client.Client {
	if cc.err != nil {
		return cc.endpoint
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, live := t.conns[cc]; !live {
		return nil
	}
	t.removeLocked(cc)
	return cc.endpoint
}

func (p *peerControlState) watchServerStreams() {
	if _, err := p.conn.AcceptStream(context.Background()); err == nil {
		p.fail(errStreamCreation, errors.New("http3: unexpected server-initiated bidirectional stream"))
	}
}

func (cc *clientConn) close() {
	close(cc.discarded)
	cc.cancel()
	select {
	case <-cc.ready:
		if cc.err != nil {
			return // An unpublished or failed endpoint is still owned by dial.
		}
		if cc.peer != nil {
			_ = cc.peer.conn.CloseWithError(errNoError, "")
		}
		if cc.endpoint != nil {
			_ = cc.endpoint.Close()
		}
	default:
		// The dialer owns and closes its unpublished socket.
	}
}

func (t *Transport) release(cc *clientConn) {
	t.mu.Lock()
	cc.users--
	if _, live := t.conns[cc]; !live || cc.users != 0 {
		t.mu.Unlock()
		return
	}
	select {
	case <-cc.ready:
		if t.closed {
			t.mu.Unlock()
			return
		}
		// Retired connections still need to acknowledge the final response
		// and FIN. Keep them subject to normal idle time and count limits.
		t.parkLocked(cc)
		evict := t.trimIdleLocked()
		t.mu.Unlock()
		for _, retired := range evict {
			retired.close()
		}
	default:
		t.removeLocked(cc)
		t.mu.Unlock()
		cc.close()
	}
}

// CloseIdleConnections closes pooled connections with no outstanding exchanges.
func (t *Transport) CloseIdleConnections() { t.closeConnections(true) }

// Close closes all pooled connections and prevents new requests.
func (t *Transport) Close() error { t.closeConnections(false); return nil }

func (t *Transport) closeConnections(idleOnly bool) {
	t.mu.Lock()
	if !idleOnly {
		t.closed = true
	}
	var removed []*clientConn
	for cc := range t.conns {
		if idleOnly && (t.closed || cc.users > 0 || cc.peer == nil || cc.peer.receivingPush()) {
			continue
		}
		t.removeLocked(cc)
		removed = append(removed, cc)
	}
	t.mu.Unlock()
	for _, cc := range removed {
		cc.close()
	}
}

// ConnectionStats returns a point-in-time snapshot for an established pooled
// host or host:port. It never initiates a connection or exposes traffic keys.
func (t *Transport) ConnectionStats(authority string) (lquic.ConnectionStats, bool) {
	cc := t.pooledConnection(authority)
	if cc == nil {
		return lquic.ConnectionStats{}, false
	}
	return cc.peer.conn.Stats(), true
}

func (t *Transport) pooledConnection(authority string) *clientConn {
	origin, ok := httpsOrigin(authority)
	if !ok {
		return nil
	}
	u, _ := url.Parse(origin)
	port := u.Port()
	if port == "" {
		port = "443"
	}
	t.mu.Lock()
	cc := t.pool[net.JoinHostPort(u.Hostname(), port)]
	t.mu.Unlock()
	if cc == nil {
		return nil
	}
	select {
	case <-cc.ready:
	default:
		return nil
	}
	if cc.err != nil || cc.peer == nil || cc.peer.closed() || cc.peer.draining() {
		return nil
	}
	return cc
}

// A published peer has completed the handshake. Done closes at the first
// closing/draining transition, without nesting the pool and connection locks.
func (p *peerControlState) closed() bool {
	select {
	case <-p.conn.Done():
		return true
	default:
		return false
	}
}
