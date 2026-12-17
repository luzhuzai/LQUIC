package http3

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"golang.org/x/net/http/httpguts"
)

// A header deadline must also interrupt a QPACK wait. The caller stops it
// before dispatch and again on return. Only the admitting goroutine touches
// timer, and a fired callback always completes before stop returns false.
type headerTimer struct {
	timer *time.Timer
	done  sync.WaitGroup
}

func (s *Server) headerDeadline(st *transport.Stream) *headerTimer {
	d := defaultTimeout(s.ReadHeaderTimeout)
	if d < 0 {
		return nil
	}
	t := new(headerTimer)
	t.done.Add(1)
	t.timer = time.AfterFunc(d, func() {
		defer t.done.Done()
		_ = st.CancelWrite(errRequestIncomplete)
		_ = st.CancelRead(errRequestIncomplete)
	})
	return t
}

func (t *headerTimer) stop() bool {
	if t == nil || t.timer == nil {
		return true
	}
	if t.timer.Stop() {
		t.timer = nil
		t.done.Done()
		return true
	}
	t.done.Wait()
	return false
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
	if path.Remote.IsValid() {
		r.RemoteAddr = path.Remote.String()
	}
	ctx := r.Context()
	if st.WasEarlyData() {
		ctx = context.WithValue(ctx, earlyDataContextKey{}, true)
	}
	if path.Local.IsValid() {
		ctx = context.WithValue(ctx, http.LocalAddrContextKey, net.UDPAddrFromAddrPort(path.Local))
	}
	// The newly decoded request has not been published to a handler.
	*r = *r.WithContext(ctx)
}
