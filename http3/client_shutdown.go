package http3

import (
	"context"
	"time"
)

// Shutdown stops admitting requests, sends a client GOAWAY and waits for
// existing exchanges, promised pushes and WebTransport sessions to finish.
// Dials already in progress remain bound by the original dial timeout.
// A context timeout leaves pending work alive. Call Shutdown again to wait
// for completion or Close to interrupt it.
func (t *Transport) Shutdown(ctx context.Context) error {
	t.mu.Lock()
	t.closed = true
	for cc := range t.conns {
		t.removeIdleLocked(cc)
		if cc.goAwaySent == nil {
			cc.goAwaySent = make(chan struct{})
			go cc.notifyShutdown()
		}
	}
	t.mu.Unlock()

	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		t.mu.Lock()
		var drained []*clientConn
		for cc := range t.conns {
			select {
			case <-cc.goAwaySent:
			default:
				continue
			}
			if cc.users != 0 || cc.peer.receivingPush() || cc.peer.conn.Streams().PendingDelivery() {
				continue
			}
			t.removeLocked(cc)
			drained = append(drained, cc)
		}
		done := len(t.conns) == 0
		t.mu.Unlock()
		for _, cc := range drained {
			cc.close()
		}
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (cc *clientConn) notifyShutdown() {
	defer close(cc.goAwaySent)
	select {
	case <-cc.ready:
	case <-cc.discarded:
		return
	}
	if cc.err != nil {
		return
	}
	p := cc.peer
	if p.webtransport != nil {
		p.webtransport.drain()
	}
	// RFC 9114 §5.2: a client's GOAWAY carries a push ID. Preserve every
	// previously promised push, including promises still in flight.
	if err := p.sendID(frameGoAway, (1<<62)-1); err != nil {
		p.fail(errInternal, err)
	}
}
