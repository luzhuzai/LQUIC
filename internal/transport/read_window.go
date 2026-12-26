package transport

import (
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
)

// readAheadLocked only governs subsequent reads of large response bodies.
// Small requests and explicit priorities continue through normal admission.
func (c *Connection) readAheadLocked(id uint64) bool {
	cc := c.recovery
	if c.state != StateEstablished || !c.handshakeConfirmed || !c.writes.Enabled() || c.mp != nil || c.paths.candidate != nil ||
		(c.cfg.CongestionControl != "" && c.cfg.CongestionControl != "newreno") ||
		cc == nil || !cc.RTT.Initialized || cc.RTT.Min <= 0 || cc.RTT.Min > 2*time.Millisecond {
		return true
	}
	if _, priority := c.streamPriorities[id]; priority {
		return true
	}
	limit := bulkFloor
	if w := c.bulk; w != nil {
		limit = max(limit, w.previous)
	}
	return cc.BytesInFlight() < limit
}

// WaitReadAhead yields before allocating and filling another chunk. It
// never owns a queue slot or a reader buffer. A single absolute deadline
// permits progress even if other streams consume every delivery update.
func WaitReadAhead(s *Stream) error {
	c := s.conn
	id := s.ID()
	var until time.Time
	var alarm *time.Timer
	var changed, aborted <-chan struct{}
	for {
		c.mu.Lock()
		if c.readAheadLocked(id) {
			c.mu.Unlock()
			return nil
		}
		if until.IsZero() {
			until = time.Now().Add(2 * time.Millisecond)
		}
		if c.activity == nil {
			c.activity = make(chan struct{})
		}
		wait := c.activity
		c.mu.Unlock()
		if alarm == nil {
			aborted = s.WriteAborted()
		}
		if changed == nil {
			// One timer for the entire wait, including notifications from
			// unrelated streams. Re-arm only if the write deadline changes.
			var at time.Time
			var err error
			changed, at, err = s.inner.WriteWait()
			if err != nil {
				return err
			}
			if s.inner.SendClosed() {
				if _, stopped := s.StopCode(); stopped {
					return streams.ErrStopped
				}
				return streams.ErrStreamClosed
			}
			if !time.Now().Before(until) {
				return nil
			}
			if at.IsZero() || at.After(until) {
				at = until
			}
			if alarm == nil {
				alarm = time.NewTimer(time.Until(at))
				defer alarm.Stop()
			} else {
				alarm.Reset(time.Until(at))
			}
		}
		select {
		case <-wait:
		case <-changed:
			changed = nil
		case <-alarm.C:
			changed = nil
		case <-aborted:
			if _, stopped := s.StopCode(); stopped {
				return streams.ErrStopped
			}
			return streams.ErrStreamClosed
		case <-c.closed:
			return c.closedError()
		}
	}
}
