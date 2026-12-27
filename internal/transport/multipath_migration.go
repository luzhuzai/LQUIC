package transport

import (
	"bytes"
	"errors"
	"time"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
)

// PathForID returns the current validated socket tuple of a multipath route.
// A migration probe does not replace the returned tuple until it succeeds.
func (c *Connection) PathForID(id multipath.PathID) (Path, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if id == 0 && c.handshakeConfirmed && !c.primaryAbandonedLocked() {
		return c.paths.active, true
	}
	if c.mp != nil {
		if r := c.mp.routes[uint64(id)]; r != nil && r.ready && !r.closed {
			return r.path, true
		}
	}
	return Path{}, false
}

// StartAdditionalPathMigration validates a new local endpoint without
// allocating a new path ID, changing the packet number space, or moving other
// paths. The caller must continue to service the old route during validation.
func (c *Connection) StartAdditionalPathMigration(id multipath.PathID, path Path) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mp == nil {
		return multipath.ErrUnsupported
	}
	r := c.mp.routes[uint64(id)]
	if r == nil || !r.ready || r.closed || r.probe != nil || !c.handshakeConfirmed ||
		c.cfg.Role != Client || c.state != StateEstablished || !path.Local.IsValid() || !path.Remote.IsValid() ||
		path == c.paths.active || c.extraPathInUseLocked(path) || (c.paths.candidate != nil && c.paths.candidate.path == path) ||
		(!isPreferred(c.peerTP, path.Remote) && (c.peerTP.DisableActiveMigration || path.Remote != r.path.Remote)) {
		return multipath.ErrNoPath
	}
	seq, ok := r.ids.sparePeer()
	if !ok {
		c.requestPathCIDLocked(r.id, r.ids)
		return ErrNoSpareCID
	}
	r.probe = c.newPathProbeLocked(path, true)
	r.probe.seq = seq
	if err := c.probeExtraLocked(r, time.Now()); err != nil {
		c.cancelExtraMigrationLocked(r)
		return err
	}
	return nil
}

func (c *Connection) extraMigrationLocked(path Path) *mpRoute {
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.ready && !r.closed && r.probe != nil && r.probe.path == path {
				return r
			}
		}
	}
	return nil
}

// Only the server can discover a changed address from peer traffic. Clients
// accept responses on an already bound socket or an explicit migration probe.
func (c *Connection) acceptsExtraTupleLocked(r *mpRoute, path Path) bool {
	if r.path == path || r.probe != nil && r.probe.path == path {
		return true
	}
	if c.cfg.Role != Server || !c.handshakeConfirmed {
		return false
	}
	if r.path == (Path{}) {
		return true
	}
	if !r.ready {
		return false
	}
	return !c.cfg.TransportParameters.DisableActiveMigration || path.Remote.Addr() == r.path.Remote.Addr() || isPreferred(c.cfg.TransportParameters, path.Local)
}

// Called only after authenticating and deduplicating the packet. An explicit
// challenge can probe a new route, but only the newest non-probing packet
// selects a route for the server's regular traffic (RFC 9000 section 9.3).
func (c *Connection) observeExtraMigrationLocked(r *mpRoute, newest bool, frames []wire.Frame) {
	path := c.paths.incoming
	v := r.probe
	if path == r.path {
		if newest && v != nil && !v.local {
			v.selected = false
		}
		return
	}
	if v == nil || v.path != path {
		if c.cfg.Role != Server {
			return
		}
		probe := false
		for _, f := range frames {
			if _, ok := f.(wire.PathChallengeFrame); ok {
				probe = true
				break
			}
		}
		if !newest && (!probe || v != nil) {
			return
		}
		if v != nil {
			c.cancelExtraMigrationLocked(r)
		}
		v = c.newPathProbeLocked(path, false)
		v.seq = r.ids.peerCurrent
		if seq, ok := r.ids.sparePeer(); ok {
			v.seq = seq
		}
		r.probe = v
	}
	if newest {
		v.selected = true
	}
}

func (c *Connection) respondExtraLocked(r *mpRoute, data [8]byte) error {
	if r.closed || len(r.ids.peer) == 0 {
		return nil
	}
	path := c.paths.incoming
	v := r.probe
	if v != nil && v.path != path {
		v = nil
	}
	if path != r.path && v == nil {
		return nil
	}
	padded := v == nil || v.local || v.validated || v.sent+1200 <= 3*v.received
	err := c.sendOnRouteLocked(tlsquic.LevelApplication, []wire.Frame{wire.PathResponseFrame{Data: data}}, padded, path, true, r)
	if errors.Is(err, errAmplificationBlocked) {
		return nil
	}
	return err
}

// The echo token identifies the validated address independently of the
// incoming packet's path. Never validate an unrelated route on a token miss.
func (c *Connection) matchPathResponseLocked(data [8]byte) error {
	if v := c.paths.candidate; v != nil {
		if _, ok := v.challenges[data]; ok {
			c.validateResponseLocked(data)
			return c.finishPathLocked()
		}
	}
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.closed || r.probe == nil {
				continue
			}
			if _, ok := r.probe.challenges[data]; ok {
				return c.confirmExtraLocked(r, data)
			}
		}
	}
	return nil
}

func (c *Connection) retireExtraPeerLocked(r *mpRoute, seq uint64) {
	e, ok := r.ids.peer[seq]
	if !ok || e.retired || seq == r.ids.peerCurrent {
		return
	}
	r.ids.retirePeer(seq)
	if e.used && len(e.token) == 16 && c.cfg.OnPeerResetToken != nil {
		c.cfg.OnPeerResetToken(bytes.Clone(e.token), false)
	}
	c.queueAppLocked(wire.PathRetireConnectionIDFrame{PathID: r.id, Sequence: seq})
}

func (c *Connection) cancelExtraMigrationLocked(r *mpRoute) {
	v := r.probe
	r.probe = nil
	if v != nil && r.ids.peer[v.seq].used {
		c.retireExtraPeerLocked(r, v.seq)
	}
}

func (c *Connection) promoteExtraMigrationLocked(r *mpRoute) error {
	v := r.probe
	old := r.path
	r.path, r.probe = v.path, nil
	if old.Local.Addr() != v.path.Local.Addr() || old.Remote.Addr() != v.path.Remote.Addr() {
		for _, ev := range r.cc.ResetPath(time.Now()) {
			for _, pkt := range ev.Packets {
				c.requeueLocked(2, pkt.Frames.Values())
			}
		}
	}
	if seq := r.ids.peerCurrent; seq != v.seq {
		r.ids.peerCurrent = v.seq
		c.retireExtraPeerLocked(r, seq)
	}
	if v.local {
		// A non-probing packet signals the move after the challenge exchange.
		return c.sendExtraLocked(r, wire.PingFrame{}, false, true)
	}
	return nil
}

// A peer might choose to provide no spare CID. Notify it once per expected
// sequence number, even if the application retries the migration repeatedly.
func (c *Connection) requestPathCIDLocked(id uint64, ids *cidState) {
	if c.mp == nil {
		return
	}
	next := ids.nextPeerSequence()
	if next > wire.MaxVarInt || next+1 <= ids.blockedCIDPlusOne {
		return
	}
	ids.blockedCIDPlusOne = next + 1
	c.queueAppLocked(wire.PathCIDsBlockedFrame{PathID: id, NextSequence: next})
}

func (s *cidState) nextPeerSequence() uint64 {
	next := s.retiredBefore
	for seq := range s.peer {
		next = max(next, seq+1)
	}
	return next
}
