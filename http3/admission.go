package http3

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"golang.org/x/net/http/httpguts"
)

// A header deadline also interrupts QPACK waits. Only the admitting
// goroutine holds this handle. It may stop the same deadline both before
// dispatch and on return, after another request has borrowed the alarm.
type headerTimer struct {
	alarm   *headerAlarm
	expired bool
}

type headerAlarm struct {
	timer  *time.Timer
	stream *transport.Stream
	done   sync.WaitGroup
}

var headerAlarms = sync.Pool{New: func() any { return new(headerAlarm) }}

func (a *headerAlarm) fire() {
	defer a.done.Done()
	_ = a.stream.CancelWrite(errRequestIncomplete)
	_ = a.stream.CancelRead(errRequestIncomplete)
}

func (s *Server) headerDeadline(st *transport.Stream) headerTimer {
	d := defaultTimeout(s.ReadHeaderTimeout)
	if d < 0 {
		return headerTimer{}
	}
	a := headerAlarms.Get().(*headerAlarm)
	a.stream = st
	a.done.Add(1)
	if a.timer == nil {
		a.timer = time.AfterFunc(d, a.fire)
	} else {
		a.timer.Reset(d)
	}
	return headerTimer{alarm: a}
}

func (t *headerTimer) stop() bool {
	if a := t.alarm; a != nil {
		t.alarm = nil
		if a.timer.Stop() {
			a.done.Done()
		} else {
			// AfterFunc has committed to the callback. Both stream
			// cancellations must finish before another request can reuse it.
			a.done.Wait()
			t.expired = true
		}
		a.stream = nil
		headerAlarms.Put(a)
	}
	return !t.expired
}

func (s *Server) validate() error {
	if _, err := s.QPACK.normalized(); err != nil {
		return err
	}
	if s.WebTransportLimits != nil && !s.WebTransportLimits.windows().valid() {
		return errors.New("http3: invalid WebTransport limits")
	}
	if s.MaxConcurrentRequests < 0 {
		return errors.New("http3: negative concurrent request limit")
	}
	for _, protocol := range s.DatagramProtocols {
		if !httpguts.ValidHeaderFieldName(protocol) || protocol == "webtransport-h3" {
			return errors.New("http3: invalid datagram protocol")
		}
	}
	return s.writeOrigins(io.Discard)
}

// Even an unread HEADERS might hold dynamic table references at the peer.
// A reset without QPACK Stream Cancellation leaves those references pinned.
func (p *peerControlState) rejectRequest(st *transport.Stream) {
	_ = st.CancelWrite(errRequestRejected)
	_ = st.CancelRead(errRequestRejected)
	if err := p.decoder.Cancel(st.ID()); err != nil {
		p.fail(errClosedCriticalStream, err)
	}
}

func (p *peerControlState) rejectHeaders(st *transport.Stream, err error) {
	code := uint64(errMessage)
	if errors.Is(err, qpack.ErrFieldSectionSize) {
		_ = st.CancelRead(errNoError)
		if cancelErr := p.decoder.Cancel(st.ID()); cancelErr != nil {
			p.fail(errClosedCriticalStream, cancelErr)
			return
		}
		if writeErr := p.writeResponseHeaders(st, nil, http.StatusRequestHeaderFieldsTooLarge); writeErr == nil {
			_ = st.Close()
			return
		}
		code = errExcessiveLoad
	} else if errors.Is(err, io.EOF) {
		code = errRequestIncomplete
	} else if _, reset := st.ResetCode(); reset {
		code = errRequestCanceled
	}
	_ = st.CancelWrite(code)
	p.abandon(st)
}

func (p *peerControlState) setRequestMetadata(r *http.Request, st *transport.Stream) {
	state := p.tlsState
	r.TLS = &state
	path := p.conn.ActivePath()
	ctx := r.Context()
	if st.WasEarlyData() {
		ctx = context.WithValue(ctx, earlyDataContextKey{}, true)
	}
	ctx = p.pathContext(ctx, r, path)
	// The newly decoded request has not been published to a handler.
	*r = *r.WithContext(ctx)
}

// The peer caches one immutable path, never the mutable UDP address
// returned by a handler's context. A migration replaces the snapshot
// without changing the metadata of already admitted requests.
type requestPath struct {
	path   transport.Path
	remote string
}

func (p *peerControlState) pathContext(ctx context.Context, r *http.Request, path transport.Path) context.Context {
	snap := p.requestPath.Load()
	if snap == nil || snap.path != path {
		snap = &requestPath{path: path}
		if path.Remote.IsValid() {
			snap.remote = path.Remote.String()
		}
		p.requestPath.Store(snap)
	}
	if snap.remote != "" {
		r.RemoteAddr = snap.remote
	}
	if !path.Local.IsValid() {
		return ctx
	}
	return &localAddrContext{Context: ctx, snapshot: snap}
}

type localAddrContext struct {
	context.Context
	snapshot *requestPath
	local    atomic.Pointer[net.UDPAddr]
}

func (c *localAddrContext) Value(key any) any {
	if key != http.LocalAddrContextKey {
		return c.Context.Value(key)
	}
	if addr := c.local.Load(); addr != nil {
		return addr
	}
	// Materialize a private address only for handlers that ask for it.
	addr := net.UDPAddrFromAddrPort(c.snapshot.path.Local)
	if c.local.CompareAndSwap(nil, addr) {
		return addr
	}
	return c.local.Load()
}
