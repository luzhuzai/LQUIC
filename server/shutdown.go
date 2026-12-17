package server

import (
	"context"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// Shutdown stops admitting new connections, waits for acknowledged stream
// delivery, and notifies connected peers before releasing the UDP sockets.
// A canceled context leaves existing connections alive for Close or retry.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.stopping = true
	peers := make(map[string]peerConn, len(s.active))
	for k, p := range s.active {
		peers[k] = p
	}
	s.mu.Unlock()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for len(peers) > 0 {
		for key, p := range peers {
			switch p.conn.State() {
			case transport.StateEstablished:
				if p.conn.Streams().PendingDelivery() {
					continue
				}
				if err := p.conn.CloseWithTransportError(0, 0, ""); err != nil {
					return err
				}
			case transport.StateHandshaking, transport.StateInitial:
				_ = p.conn.CloseWithTransportError(0, 0, "")
			}
			// The worker may be blocked on a full send queue. Keep observing
			// ctx while it drains, including any pending CONNECTION_CLOSE.
			if !p.worker.sendMu.TryLock() {
				continue
			}
			if !p.worker.sender.Pending() {
				s.flushPeerLocked(key, p)
				if !p.worker.sender.Pending() {
					delete(peers, key)
				}
			}
			p.worker.sendMu.Unlock()
		}
		if len(peers) > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-ticker.C:
			}
		}
	}
	return s.Close()
}
