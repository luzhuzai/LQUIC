package transport

import (
	"context"
	"errors"
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
)

// Per direction, IDs lower than opened are implicitly open (RFC 9000 §3.2).
// Allocate stream state only on the first frame or Accept. One large stream
// ID must not cause an allocation for every intervening stream.
type incomingStreams struct {
	opened, accepted uint64
}

func (c *Connection) notePeerStreamLocked(id uint64) {
	in := &c.incoming[id>>1&1]
	if n := id>>2 + 1; n > in.opened {
		in.opened = n
		c.signalAcceptLocked(id&2 != 0)
	}
}

func (c *Connection) signalAcceptLocked(uni bool) {
	ch := c.bidiStreamAvailable
	if uni {
		ch = c.uniStreamAvailable
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

func (c *Connection) incomingQueuedLocked(id uint64) bool {
	in := &c.incoming[id>>1&1]
	return !streamInitiatedByLocal(c.cfg.Role, id) && id>>2 >= in.accepted && id>>2 < in.opened
}

// AcceptStream waits for the next peer-initiated bidirectional stream.
func (c *Connection) AcceptStream(ctx context.Context) (*Stream, error) {
	return c.acceptStream(ctx, false)
}

// AcceptUniStream waits for the next peer-initiated unidirectional stream.
func (c *Connection) AcceptUniStream(ctx context.Context) (*Stream, error) {
	return c.acceptStream(ctx, true)
}

func (c *Connection) acceptStream(ctx context.Context, uni bool) (*Stream, error) {
	if ctx == nil {
		return nil, errors.New("transport: nil context")
	}
	var typ uint64
	if c.cfg.Role == Client {
		typ = 1
	}
	ch := c.bidiStreamAvailable
	if uni {
		typ |= 2
		ch = c.uniStreamAvailable
	}
	for {
		c.mu.Lock()
		in := &c.incoming[typ>>1]
		if in.accepted < in.opened {
			id := in.accepted<<2 | typ
			st, ready := c.reapedIncoming[id]
			if !ready {
				var err error
				st, err = c.getOrOpenPeerReceiveStreamLocked(id)
				if err != nil {
					c.mu.Unlock()
					return nil, err
				}
			} else {
				delete(c.reapedIncoming, id)
			}
			in.accepted++
			if in.accepted < in.opened {
				c.signalAcceptLocked(uni)
			}
			if !ready {
				c.maybeReapStreamLocked(id, st)
			}
			c.mu.Unlock()
			return &Stream{conn: c, inner: st}, nil
		}
		c.mu.Unlock()
		select {
		case <-ch:
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.closed:
			return nil, c.closedError()
		}
	}
}

// MAX_STREAMS can release multiple writers at once. Use a generation channel
// per direction to wake them all without interfering with regular stream I/O.
func (c *Connection) grantStreamsLocked(uni bool, maximum uint64) {
	index, limit := 0, &c.peerMaxStreamsBidi
	if uni {
		index, limit = 1, &c.peerMaxStreamsUni
	}
	if maximum <= *limit {
		return
	}
	*limit = maximum
	c.wakeOpenersLocked(index)
}

// Reserve one stream credit per notification. A newly arriving caller
// cannot steal a grant from a blocked opener. Cancellation transfers an
// unused reservation to the next waiter without another MAX_STREAMS.
type streamWaiter struct {
	prev, next *streamWaiter
	ready      chan struct{}
	reserved   bool
}

func (c *Connection) unlinkOpenerLocked(i int, w *streamWaiter) {
	if w.prev == nil {
		c.creditChanged[i] = w.next
	} else {
		w.prev.next = w.next
	}
	if w.next == nil {
		c.creditTail[i] = w.prev
	} else {
		w.next.prev = w.prev
	}
	w.next, w.prev = nil, nil
}
func (c *Connection) wakeOpenersLocked(i int) {
	opened, limit := c.openedLocalBidi, c.peerMaxStreamsBidi
	if i == 1 {
		opened, limit = c.openedLocalUni, c.peerMaxStreamsUni
	} else if c.earlyIndex < c.earlyCount && c.state < StateClosing {
		return
	}
	for c.creditChanged[i] != nil && (c.state >= StateClosing || opened+c.reserved[i] < limit) {
		w := c.creditChanged[i]
		c.unlinkOpenerLocked(i, w)
		w.reserved = true
		c.reserved[i]++
		close(w.ready)
	}
}
func (c *Connection) openStreamSync(ctx context.Context, uni bool) (*Stream, error) {
	if ctx == nil {
		return nil, errors.New("transport: nil context")
	}
	i := 0
	if uni {
		i = 1
	}
	wait := c.lockForStream()
	defer c.mu.Unlock()
	for {
		if err := ctx.Err(); err != nil {
			c.wakeOpenersLocked(i)
			return nil, err
		}
		id, err := c.openStreamLocked(uni)
		if err == nil {
			st, _ := c.streamManager.Get(id)
			if trace := c.cfg.StreamTrace; trace != nil {
				trace(StreamEvent{Kind: StreamOpened, Conn: c, StreamID: id, Context: ctx, At: time.Now(), LockWait: wait})
			}
			return &Stream{conn: c, inner: st}, nil
		}
		if !errors.Is(err, ErrPeerStreamLimit) {
			return nil, err
		}
		w := &streamWaiter{prev: c.creditTail[i], ready: make(chan struct{})}
		if w.prev != nil {
			w.prev.next = w
		} else {
			c.creditChanged[i] = w
		}
		c.creditTail[i] = w
		var start time.Time
		if c.perf != nil {
			start = time.Now()
		}
		c.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-c.closed:
		case <-w.ready:
		}
		wait += c.lockForStream()
		if c.perf != nil {
			c.perf.StreamCreditWait.record(time.Since(start))
		}
		if w.reserved {
			c.reserved[i]--
		} else {
			c.unlinkOpenerLocked(i, w)
		}
		if c.state >= StateClosing {
			if c.closeErr != nil {
				return nil, c.closeErr
			}
			return nil, errors.New("transport: connection closed")
		}
	}
}

// OpenStreamSync opens a bidirectional stream, waiting for MAX_STREAMS.
func (c *Connection) OpenStreamSync(ctx context.Context) (*Stream, error) {
	return c.openStreamSync(ctx, false)
}

// OpenUniStreamSync opens a unidirectional stream, waiting for MAX_STREAMS.
func (c *Connection) OpenUniStreamSync(ctx context.Context) (*Stream, error) {
	return c.openStreamSync(ctx, true)
}

// Ensure implicit-open stream creation continues to share stream state with
// receive and control frames that arrived ahead of their predecessors.
func (c *Connection) createPeerStreamLocked(id uint64, canWrite bool) (*streams.Stream, error) {
	st, err := c.streamManager.Open(id, true, canWrite)
	if err != nil {
		return nil, err
	}
	c.streamManager.ExtendReceiveStreamLimit(id, c.localStreamReceiveLimit(id))
	if canWrite && c.hasPeerTP {
		c.streamManager.UpdateSendStreamLimit(id, c.peerTP.InitialMaxStreamDataBidiLocal)
	}
	c.notePeerStreamLocked(id)
	return st, nil
}
