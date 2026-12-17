package transport

import (
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
)

// Idle and handshake expiration silently discard state without sending a close.
func (c *Connection) expireLocked(err error) {
	c.closeErr = err
	if c.streamManager != nil {
		c.streamManager.AbortReads()
	}
	if c.tls != nil {
		_ = c.tls.Close()
	}
	c.finishClosedLocked()
}

func (c *Connection) idleDeadlineLocked() time.Time {
	idle := c.idleTimeoutLocked()
	if idle == 0 || c.lastPacketReceived.IsZero() {
		return time.Time{}
	}
	// RFC 9000 section 10.1 permits just the first ack-eliciting send to
	// restart the timer after reception. PTO retries cannot prolong it.
	start := c.lastPacketReceived
	if c.firstSendAfterReceive.After(start) {
		start = c.firstSendAfterReceive
	}
	space := recovery.Initial
	if c.handshakeConfirmed {
		space = recovery.Application
	} else if c.keysWrite[tlsquic.LevelHandshake] != nil || c.keysRead[tlsquic.LevelHandshake] != nil {
		space = recovery.Handshake
	}
	var pto time.Duration
	if !c.primaryAbandonedLocked() {
		pto = c.recovery.BasePTO(space, -1)
	}
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.ready && !r.closed {
				pto = max(pto, r.cc.BasePTO(recovery.Application, -1))
			}
		}
	}
	return start.Add(max(idle, multiplyDuration(pto, 3)))
}

func (c *Connection) keepAliveDeadlineLocked() time.Time {
	period := c.cfg.KeepAlivePeriod
	// Wait for a fresh authenticated packet on any path before sending
	// another PING. Recovery handles loss of an outstanding probe.
	if period <= 0 || c.state != StateEstablished || !c.handshakeConfirmed ||
		c.keysWrite[tlsquic.LevelApplication] == nil || c.lastPacketReceived.IsZero() ||
		!c.firstSendAfterReceive.IsZero() || len(c.pending) != 0 {
		return time.Time{}
	}
	if idle := c.idleTimeoutLocked(); idle > 0 {
		period = min(period, max(time.Millisecond, idle/2))
	}
	return c.lastPacketReceived.Add(period)
}
