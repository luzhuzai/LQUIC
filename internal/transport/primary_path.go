package transport

import (
	"bytes"
	"slices"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
)

func (c *Connection) primaryAbandonedLocked() bool {
	return c.mp != nil && c.mp.primaryClosed
}

// Keep the original path's packet number space separate. Changing which
// socket drives the timer and control traffic must never renumber a path.
func (c *Connection) activeRouteLocked() *mpRoute {
	if !c.primaryAbandonedLocked() {
		return nil
	}
	return c.mp.survivor(0)
}

func (m *multiState) survivor(exclude uint64) *mpRoute {
	var best *mpRoute
	for _, r := range m.routes {
		if !r.ready || r.closed || r.id == exclude {
			continue
		}
		if best == nil || m.status[best.id].backup && !m.status[r.id].backup ||
			m.status[best.id].backup == m.status[r.id].backup && r.id < best.id {
			best = r
		}
	}
	return best
}

func (c *Connection) closePrimaryLocked(local bool, code uint64) error {
	m := c.mp
	now := time.Now()
	if !local && m.primaryReleaseAt.IsZero() {
		m.primaryReleaseAt = now.Add(multiplyDuration(c.currentPTO(), 3))
	}
	if m.primaryClosed {
		return nil
	}
	if m.survivor(0) == nil {
		if local {
			return multipath.ErrNoPath
		}
		c.initiateTransportCloseLocked(0x10, 0, "peer abandoned the only open path")
		return nil
	}
	m.primaryClosed = true
	_ = m.scheduler.Abandon(0)
	c.paths.candidate = nil
	for seq, e := range c.cids.peer {
		if e.used && !e.retired && len(e.token) == 16 && c.cfg.OnPeerResetToken != nil {
			c.cfg.OnPeerResetToken(bytes.Clone(e.token), false)
		}
		e.retired = true
		c.cids.peer[seq] = e
	}
	c.out = slices.DeleteFunc(c.out, func(pkt OutboundDatagram) bool {
		return !c.extraPathInUseLocked(pkt.Path)
	})
	c.queueAppLocked(wire.PathAbandonFrame{PathID: 0, ErrorCode: code})
	for _, ev := range c.recovery.ResetPath(now) {
		for _, p := range ev.Packets {
			c.requeueLocked(2, p.Frames.Values())
		}
	}
	return nil
}

func (c *Connection) releasePrimaryLocked(now time.Time) {
	m := c.mp
	if m.primaryReleased || m.primaryReleaseAt.IsZero() || now.Before(m.primaryReleaseAt) {
		return
	}
	m.primaryReleased = true
	if c.cfg.OnLocalCID != nil {
		for _, e := range c.cids.local {
			c.cfg.OnLocalCID(bytes.Clone(e.cid), false)
		}
	}
	// Preserve packet statistics in Paths() after dropping the replay window.
	s := &c.spaces[2]
	s.ranges, s.ackPending = nil, false
}
