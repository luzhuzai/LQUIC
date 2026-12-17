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

// A header deadline must also interrupt a QPACK wait. Stop the timer before
// dispatch so that it can never cancel a healthy long-running response.
func (s *Server) headerDeadline(st *transport.Stream) func() bool {
	d := defaultTimeout(s.ReadHeaderTimeout)
	if d < 0 {
		return func() bool { return true }
	}
	expired := make(chan struct{})
	timer := time.AfterFunc(d, func() {
		defer close(expired)
		_ = st.CancelWrite(errRequestIncomplete)
		_ = st.CancelRead(errRequestIncomplete)
	})
	return sync.OnceValue(func() bool {
		if timer.Stop() {
			return true
		}
		<-expired
		return false
	})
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
	ctx := context.WithValue(r.Context(), earlyDataContextKey{}, st.WasEarlyData())
	if path.Local.IsValid() {
		ctx = context.WithValue(ctx, http.LocalAddrContextKey, net.UDPAddrFromAddrPort(path.Local))
	}
	// The newly decoded request has not been published to a handler.
	*r = *r.WithContext(ctx)
}
