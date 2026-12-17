package http3

import (
	"context"
	"net/http"
	"time"
)

// ServerStats is a snapshot of HTTP/3 request admission since server creation.
// Admitted includes incomplete headers and requests ending in an HTTP error.
// Pushes and WebTransport data streams are not separate requests.
type ServerStats struct {
	Connections                        int
	ActiveRequests, PeakRequests       int
	AdmittedRequests, RejectedRequests uint64
}

// Stats reads the admission counters without retaining peer information.
func (s *Server) Stats() ServerStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return ServerStats{
		Connections: len(s.peers), ActiveRequests: s.active, PeakRequests: s.peak,
		AdmittedRequests: s.admitted, RejectedRequests: s.rejected,
	}
}

// beginRequest assigns an admission decision before processing HEADERS.
// WebTransport data streams belong to existing requests and bypass this gate.
func (s *Server) beginRequest(p *peerControlState, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.MaxConcurrentRequests > 0 && s.active >= s.MaxConcurrentRequests {
		s.rejected++
		return false
	}
	if _, ok := s.peers[p]; !ok {
		return false
	}
	s.peers[p] = max(s.peers[p], id+4)
	s.active++
	s.admitted++
	s.peak = max(s.peak, s.active)
	return true
}

func (s *Server) endRequest() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}

// Shutdown sends GOAWAY, rejects new requests and waits for the current
// handlers, pushes, WebTransport sessions and QUIC delivery acknowledgments.
// A context timeout leaves the endpoint available for a later Close.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	ep := s.endpoint
	if s.stopAccept != nil {
		s.stopAccept()
	}
	peers := make(map[*peerControlState]uint64, len(s.peers))
	for p, id := range s.peers {
		peers[p] = id
	}
	s.mu.Unlock()
	sent := make(chan struct{}, len(peers))
	for p, id := range peers {
		if p.webtransport != nil {
			p.webtransport.drain()
		}
		go func() {
			// Largest client-initiated bidirectional ID is 2^62 - 4.
			if err := p.sendID(frameGoAway, min(id, (1<<62)-4)); err != nil {
				p.fail(errInternal, err)
			}
			sent <- struct{}{}
		}()
	}
	for range peers {
		select {
		case <-sent:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		s.mu.Lock()
		active := s.active
		s.mu.Unlock()
		if active == 0 && drained(peers) {
			if ep != nil {
				return ep.Shutdown(ctx)
			}
			return s.Close()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func drained(peers map[*peerControlState]uint64) bool {
	for p := range peers {
		select {
		case <-p.conn.Done():
			continue
		default:
		}
		p.mu.Lock()
		pushes := len(p.push.active)
		p.mu.Unlock()
		if pushes != 0 {
			return false
		}
		if wt := p.webtransport; wt != nil {
			wt.mu.Lock()
			active := len(wt.sessions)
			wt.mu.Unlock()
			if active != 0 {
				return false
			}
		}
	}
	return true
}

func (s *Server) handler() http.Handler {
	if s.Handler != nil {
		return s.Handler
	}
	return http.DefaultServeMux
}
