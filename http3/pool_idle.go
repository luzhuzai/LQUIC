package http3

import (
	"container/list"
	"time"
)

// Entries and timers belong to a particular idle period, not to the socket's
// entire lifetime. A timer racing with reuse must not close a newer exchange.
type idleConns = list.List
type idleEntry = list.Element

func (t *Transport) removeIdleLocked(cc *clientConn) {
	if cc.idle != nil {
		t.idle.Remove(cc.idle)
		cc.idle = nil
	}
	if cc.timer != nil {
		cc.timer.Stop()
		cc.timer = nil
	}
}

func (t *Transport) removeLocked(cc *clientConn) {
	t.removeIdleLocked(cc)
	delete(t.conns, cc)
	if t.pool[cc.key] == cc {
		delete(t.pool, cc.key)
	}
}

func (t *Transport) parkLocked(cc *clientConn) {
	entry := t.idle.PushBack(cc)
	cc.idle = entry
	timeout := t.IdleConnTimeout
	if timeout == 0 {
		timeout = 90 * time.Second
	}
	if timeout > 0 {
		cc.timer = time.AfterFunc(timeout, func() {
			t.mu.Lock()
			if cc.idle != entry {
				t.mu.Unlock()
				return
			}
			if cc.peer.receivingPush() {
				cc.timer.Reset(timeout)
				t.mu.Unlock()
				return
			}
			t.removeLocked(cc)
			t.mu.Unlock()
			cc.close()
		})
	}
}

func (t *Transport) trimIdleLocked() []*clientConn {
	limit := t.MaxIdleConns
	if limit == 0 {
		limit = 100
	}
	var evict []*clientConn
	for e := t.idle.Front(); e != nil && t.idle.Len() > limit; {
		cc := e.Value.(*clientConn)
		e = e.Next()
		if !cc.peer.receivingPush() {
			t.removeLocked(cc)
			evict = append(evict, cc)
		}
	}
	return evict
}

// While receiving a push, a connection can become idle on the request side
// without being eligible for eviction. Enforce the count limit again on push
// completion, including when the separate idle timer is disabled.
func (p *peerControlState) pushIdleChanged() {
	t := p.clientPool
	if t == nil {
		return
	}
	t.mu.Lock()
	evict := t.trimIdleLocked()
	t.mu.Unlock()
	for _, cc := range evict {
		cc.close()
	}
}
