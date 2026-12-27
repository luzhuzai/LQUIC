package transport

import (
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Managed endpoints have a single scheduling owner. Caller-driven packet
// loops continue to submit directly to pending, including before Attach.
func (c *Connection) enableWritesLocked() {
	s := c.scheduler
	if s == nil || c.writes.Enabled() || c.state != StateEstablished || c.keysWrite[tlsquic.LevelApplication] == nil {
		return
	}
	var onQueue func(uint64, int, time.Duration)
	if trace := c.cfg.StreamTrace; trace != nil {
		onQueue = func(id uint64, depth int, waited time.Duration) {
			trace(StreamEvent{Kind: StreamQueued, Conn: c, StreamID: id, At: time.Now(), ReadyDepth: depth, LockWait: waited})
		}
	}
	c.writes.SetPending(len(c.pending))
	c.writes.StartWithBudget(maxPending, c.streamPayloadBase(), c.perf != nil, func() { s.wakeJob(&c.job) }, onQueue)
}

// After a window reduction, cap write-ahead at two flights. One
// scheduler burst remains available even on a small path. Preserve the
// full pipeline during startup and for paths with independent schedulers.
func (c *Connection) writeAheadLimit() int {
	cc := c.recovery
	if c.mp != nil || cc.BBREnabled() || cc.Congestion.Window < cc.Congestion.SlowStartThresh {
		return maxPending
	}
	return min(maxPending, max(16, cc.Congestion.Window/cc.Congestion.MSS*2))
}

// Preserve the connection's single priority scheduler. Only the engine
// sees pending and handles packetization, path limits, pacing and recovery.
func (c *Connection) drainWritesLocked() {
	c.drainIfAloneLocked(nil)
}

func (c *Connection) drainIfAloneLocked(owner *streams.Stream) bool {
	// Each stream appears only once per drain. BufferWrite already folded
	// FIN into any data in that stream's batch. Only older frames can
	// match a standalone FIN. Save the length as append may move pending.
	previous := len(c.pending)
	depth, since := c.writes.DrainIfAlone(owner, func(f wire.StreamFrame) {
		if c.state >= StateClosing {
			f.ReleaseData()
			return
		}
		if f.Fin && len(f.Data) == 0 && mergePendingFIN(c.pending[:previous], f.StreamID, f.Offset) {
			return
		}
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: newFlightStream(f)})
	})
	if depth > 0 && c.perf != nil {
		c.perf.ReadyHigh = max(c.perf.ReadyHigh, depth)
		c.perf.QueueHigh = max(c.perf.QueueHigh, len(c.pending))
		if c.queuedAt.IsZero() || since.Before(c.queuedAt) {
			c.queuedAt = since
		}
	}
	return depth != 0
}

// FIN coalescing is optional. Empty streams have no data to merge, and
// control frames or standalone FINs can push the queue beyond maxPending.
// Limit the search even when the peer grants a very large stream count.
func mergePendingFIN(pending []queuedFrame, id, off uint64) bool {
	if off == 0 {
		return false
	}
	if len(pending) > maxPending {
		pending = pending[len(pending)-maxPending:]
	}
	for i := len(pending) - 1; i >= 0; i-- {
		prev, ok := outgoingStream(pending[i].frame)
		if !ok || prev.StreamID != id {
			continue
		}
		if pending[i].level == tlsquic.LevelApplication && !prev.Fin && prev.Offset+uint64(len(prev.Data)) == off {
			if owner, ok := pending[i].frame.(*flightStream); ok {
				// Managed frames belong exclusively to pending until sent.
				// Keep the carrier and its inline recovery slot for FIN.
				owner.Fin = true
			} else {
				prev.Fin = true
				pending[i].frame = prev
			}
			return true
		}
		break
	}
	return false
}

// Retry under the engine lock before subscribing to activity. Credit may
// already have arrived since the optimistic attempt.
func (c *Connection) bufferLocked(st *streams.Stream, p []byte, opts streams.WriteOptions, waited time.Duration) (int, error) {
	n, err := st.Buffer(&c.writes, p, opts, waited)
	switch err {
	case streams.ErrSendQueueFull:
		if c.perf != nil {
			c.perf.QueueFull++
		}
		return 0, streams.ErrWouldBlock
	case streams.ErrWouldBlock:
		if c.perf != nil {
			c.perf.FlowBlocked++
		}
		c.notifyBlockedLocked(st.ID())
	}
	return n, err
}

func (c *Connection) earlySubmission(id uint64) bool {
	return c.cfg.Role == Client && id%4 == 0 && id/4 < uint64(c.earlyCount)
}

// TryWriteFinal lets HTTP/3 deliver an in-memory message on the request
// goroutine when the entire message fits. It never waits for queue space
// or flow control. Retry a short write with WriteFinal on just the suffix.
func TryWriteFinal(s *Stream, p []byte) (int, error) {
	return tryWrite(s, p, true)
}

// TryWritePrefix makes at most one admission without setting FIN.
// A blocked prefix leaves the suffix for the asynchronous uploader.
func TryWritePrefix(s *Stream, p []byte) (int, error) {
	return tryWrite(s, p, false)
}

func tryWrite(s *Stream, p []byte, fin bool) (int, error) {
	if !s.conn.writes.Enabled() || s.conn.earlySubmission(s.ID()) {
		return 0, nil
	}
	n, err := s.publish(p, streams.WriteOptions{Final: fin}, 0)
	if err == streams.ErrWouldBlock || err == streams.ErrSendQueueFull {
		return 0, nil
	}
	return n, err
}

func (s *Stream) publish(p []byte, opts streams.WriteOptions, waited time.Duration) (int, error) {
	c := s.conn
	if !opts.Final || len(p) == 0 || len(p) > packetCapacity {
		return s.inner.Buffer(&c.writes, p, opts, waited)
	}
	var claim bool
	n, err := s.inner.BufferWithClaim(&c.writes, p, opts, waited, &claim)
	if claim {
		if c.mu.TryLock() {
			sched, key := c.scheduler, c.job.key
			c.mu.Unlock()
			if sched != nil && sched.TryDispatch != nil && sched.TryDispatch(c, key, s) {
				return n, err
			}
		}
		c.writes.Wake(s.inner)
	}
	return n, err
}
