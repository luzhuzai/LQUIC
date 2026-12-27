package transport

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
)

// The handshake path remains in Connection. Other paths only have 1-RTT
// packet numbers. They share TLS keys, streams and flow control but never
// share nonces, ACK ranges, RTT estimates or congestion budgets.
type multiState struct {
	primaryClosed, primaryReleased bool
	primaryReleaseAt               time.Time
	scheduler                      *multipath.Manager
	routes                         map[uint64]*mpRoute
	local                          map[string]*mpRoute
	incoming                       *mpRoute
	dest                           []byte
	peerMax                        uint64
	status                         map[uint64]pathStatus
}
type pathStatus struct {
	nextSend, nextReceive uint64
	backup                bool
}
type mpRoute struct {
	largestNonProbePlusOne uint64
	id                     uint64
	path                   Path
	pn                     pnSpace
	largestAcked           int64
	cc                     *recovery.Controller
	ids                    *cidState
	probe                  *pathValidation
	ready, closed          bool
	releaseAt              time.Time
	released               bool
	sent, received         uint64
}

func (c *Connection) startMultipathLocked() error {
	if c.cfg.Multipath == nil || !c.peerTP.HasInitialMaxPathID || c.mp != nil {
		return nil
	}
	scheduler, err := multipath.NewManager(c.cfg.Multipath)
	if err != nil {
		return err
	}
	c.mp = &multiState{scheduler: scheduler, routes: make(map[uint64]*mpRoute), local: make(map[string]*mpRoute), peerMax: c.peerTP.InitialMaxPathID, status: make(map[uint64]pathStatus)}
	return c.allocatePathsLocked()
}

func (c *Connection) allocatePathsLocked() error {
	m := c.mp
	for id := uint64(len(m.routes) + 1); id <= min(c.cfg.TransportParameters.InitialMaxPathID, m.peerMax); id++ {
		pid, err := m.scheduler.AddPath()
		if err != nil {
			return err
		}
		if uint64(pid) != id {
			return errors.New("multipath: invalid scheduler path ID")
		}
		cc, err := makeController(c.cfg)
		if err != nil {
			return err
		}
		cc.SetClientRole(c.cfg.Role == Client)
		cc.SetHandshakeConfirmed()
		cc.SetPeerAddressValidated()
		cc.SetMaxAckDelay(time.Duration(c.peerTP.MaxAckDelay) * time.Millisecond)
		ids := newCIDState(nil, nil, c.cfg.TransportParameters.ActiveConnectionIDLimit, c.peerTP.ActiveConnectionIDLimit)
		clear(ids.local)
		clear(ids.localByCID)
		clear(ids.peer)
		clear(ids.peerByCID)
		ids.nextLocal = 0
		r := &mpRoute{id: id, cc: cc, ids: ids, pn: pnSpace{largest: -1}, largestAcked: -1}
		m.routes[id] = r
		if err = c.issuePathCIDLocked(r); err != nil {
			return err
		}
	}
	return nil
}

func (c *Connection) queueAppLocked(f wire.Frame) {
	if c.perf != nil {
		if c.queuedAt.IsZero() {
			c.queuedAt = time.Now()
		}
		c.perf.QueueHigh = max(c.perf.QueueHigh, len(c.pending)+1)
	}
	if len(c.pending) == 0 {
		c.wakeLocked()
	}
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: f})
}

func (c *Connection) issuePathCIDLocked(r *mpRoute) error {
	if r.closed || r.ids.activeLocalCount() >= min(r.ids.peerLimit, 2) {
		return nil
	}
	var cid []byte
	var err error
	if c.cfg.GenerateConnectionID != nil {
		cid, err = c.cfg.GenerateConnectionID()
	} else {
		cid = make([]byte, len(c.cfg.LocalConnID))
		_, err = rand.Read(cid)
	}
	if err != nil {
		return err
	}
	if len(cid) == 0 || len(cid) != len(c.cfg.LocalConnID) || len(cid) > wire.MaxConnectionIDLen || r.ids.nextLocal > wire.MaxVarInt {
		return errors.New("multipath: invalid path CID")
	}
	var token [16]byte
	if c.cfg.StatelessResetToken != nil {
		token = c.cfg.StatelessResetToken(cid)
	} else if _, err = rand.Read(token[:]); err != nil {
		return err
	}
	if err := c.checkLocalPathCIDLocked(cid, token[:]); err != nil {
		return err
	}
	ids := r.ids
	seq := ids.nextLocal
	ids.nextLocal++
	ids.local[seq] = cidEntry{cid: bytes.Clone(cid), token: token[:]}
	ids.localByCID[string(cid)] = seq
	ids.localTokens[string(token[:])] = seq
	c.mp.local[string(cid)] = r
	if c.cfg.OnLocalCID != nil {
		c.cfg.OnLocalCID(bytes.Clone(cid), true)
	}
	c.queueAppLocked(wire.PathNewConnectionIDFrame{PathID: r.id, Sequence: seq, ConnectionID: bytes.Clone(cid), StatelessResetToken: token})
	return nil
}

// CID and reset-token uniqueness is connection-wide even though sequence
// numbers are scoped to a single path.
func (c *Connection) checkPeerPathCIDLocked(owner *mpRoute, cid, token []byte) error {
	if c.mp == nil {
		return nil
	}
	check := func(ids *cidState) error {
		if _, exists := ids.peerByCID[string(cid)]; exists {
			return errors.New("multipath: reused path CID")
		}
		if _, exists := ids.peerTokens[string(token)]; exists {
			return errors.New("multipath: reused path reset token")
		}
		return nil
	}
	if owner != nil {
		if err := check(c.cids); err != nil {
			return err
		}
	}
	for _, r := range c.mp.routes {
		if r != owner {
			if err := check(r.ids); err != nil {
				return err
			}
		}
	}
	return nil
}

func (c *Connection) checkLocalPathCIDLocked(cid, token []byte) error {
	if c.mp == nil {
		return nil
	}
	if c.cids.acceptsLocal(cid) || c.mp.local[string(cid)] != nil {
		return errors.New("multipath: reused local CID")
	}
	if _, exists := c.cids.localTokens[string(token)]; exists {
		return errors.New("multipath: reused local reset token")
	}
	for _, r := range c.mp.routes {
		if r.ids.acceptsLocal(cid) {
			return errors.New("multipath: reused local CID")
		}
		if _, exists := r.ids.localTokens[string(token)]; exists {
			return errors.New("multipath: reused local reset token")
		}
	}
	return nil
}

// Suppress stale control frames queued for retransmission or PTO probes.
func (c *Connection) pathFrameObsoleteLocked(frame wire.Frame) bool {
	if c.cids == nil {
		return false
	}
	switch x := frame.(type) {
	case wire.NewConnectionIDFrame:
		_, active := c.cids.local[x.Sequence]
		return !active || c.primaryAbandonedLocked()
	case wire.RetireConnectionIDFrame:
		_, pending := c.cids.pendingRetire[x.Sequence]
		return !pending || c.primaryAbandonedLocked()
	}
	if c.mp == nil {
		return false
	}
	switch x := frame.(type) {
	case wire.PathNewConnectionIDFrame:
		r := c.mp.routes[x.PathID]
		if r == nil || r.closed {
			return true
		}
		_, active := r.ids.local[x.Sequence]
		return !active
	case wire.PathRetireConnectionIDFrame:
		r := c.mp.routes[x.PathID]
		if r == nil || r.closed {
			return true
		}
		_, pending := r.ids.pendingRetire[x.Sequence]
		return !pending
	case wire.PathStatusFrame:
		r := c.mp.routes[x.PathID]
		return (x.PathID == 0 && c.mp.primaryClosed) || (r != nil && r.closed) || x.Sequence+1 < c.mp.status[x.PathID].nextSend
	case wire.PathCIDsBlockedFrame:
		ids := c.cids
		if x.PathID == 0 {
			if c.mp.primaryClosed {
				return true
			}
		} else {
			r := c.mp.routes[x.PathID]
			if r == nil || r.closed {
				return true
			}
			ids = r.ids
		}
		_, spare := ids.sparePeer()
		return spare || x.NextSequence != ids.nextPeerSequence()
	}
	return false
}

func (c *Connection) receivePathCIDLocked(r *mpRoute, f wire.PathNewConnectionIDFrame) error {
	if r.closed {
		return nil
	}
	if f.RetirePriorTo > f.Sequence || len(f.ConnectionID) == 0 || len(f.ConnectionID) > wire.MaxConnectionIDLen {
		return wire.ErrMalformed
	}
	if err := c.checkPeerPathCIDLocked(r, f.ConnectionID, f.StatelessResetToken[:]); err != nil {
		return err
	}
	ids := r.ids
	if len(ids.peer) == 0 {
		ids.peerCurrent = f.Sequence
		ids.peer[f.Sequence] = cidEntry{cid: bytes.Clone(f.ConnectionID), token: bytes.Clone(f.StatelessResetToken[:])}
		ids.peerByCID[string(f.ConnectionID)] = f.Sequence
		ids.peerTokens[string(f.StatelessResetToken[:])] = f.Sequence
		ids.peerRetirePriorTo = f.RetirePriorTo
		return nil
	}
	_, retire, err := ids.receiveNewPeer(wire.NewConnectionIDFrame{Sequence: f.Sequence, RetirePriorTo: f.RetirePriorTo, ConnectionID: f.ConnectionID, StatelessResetToken: f.StatelessResetToken[:]})
	if err != nil {
		return err
	}
	if r.ready && r.probe != nil && ids.peer[r.probe.seq].retired {
		c.cancelExtraMigrationLocked(r)
	}
	for _, seq := range retire {
		c.queueAppLocked(wire.PathRetireConnectionIDFrame{PathID: r.id, Sequence: seq})
		if e := ids.peer[seq]; e.used && c.cfg.OnPeerResetToken != nil {
			c.cfg.OnPeerResetToken(bytes.Clone(e.token), false)
		}
	}
	return nil
}

func (c *Connection) MultipathNegotiated() bool { c.mu.Lock(); defer c.mu.Unlock(); return c.mp != nil }

// StartAdditionalPath reserves an unused path ID and probes a new UDP route.
// The endpoint keeps the socket alive until abandonment or connection close.
func (c *Connection) StartAdditionalPath(path Path) (multipath.PathID, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mp == nil {
		return 0, multipath.ErrUnsupported
	}
	if !c.handshakeConfirmed || c.cfg.Role != Client || c.state != StateEstablished || !path.Local.IsValid() || !path.Remote.IsValid() || path == c.paths.active || c.extraPathInUseLocked(path) || (c.paths.candidate != nil && c.paths.candidate.path == path) || (path.Remote != c.paths.active.Remote && !isPreferred(c.peerTP, path.Remote)) || (c.peerTP.DisableActiveMigration && !isPreferred(c.peerTP, path.Remote)) {
		return 0, multipath.ErrNoPath
	}
	var waiting *mpRoute
	for id := uint64(1); id <= uint64(len(c.mp.routes)); id++ {
		r := c.mp.routes[id]
		if r.closed || r.path != (Path{}) {
			continue
		}
		if len(r.ids.peer) == 0 {
			if waiting == nil {
				waiting = r
			}
			continue
		}
		r.path = path
		r.probe = c.newPathProbeLocked(path, true)
		if err := c.probeExtraLocked(r, time.Now()); err != nil {
			c.closeExtraLocked(r, true, 0)
			return 0, err
		}
		return multipath.PathID(id), nil
	}
	if waiting != nil {
		c.requestPathCIDLocked(waiting.id, waiting.ids)
		return 0, ErrNoSpareCID
	}
	return 0, multipath.ErrNoPath
}

func (c *Connection) extraPathInUseLocked(path Path) bool {
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if !r.closed && (r.path == path || r.probe != nil && r.probe.path == path) {
				return true
			}
		}
	}
	return false
}

func (c *Connection) newPathProbeLocked(path Path, local bool) *pathValidation {
	return &pathValidation{path: path, local: local, expires: time.Now().Add(multiplyDuration(max(time.Second, c.currentPTO()), 3)), challenges: make(map[[8]byte]bool)}
}

func (c *Connection) observeExtraLocked(r *mpRoute, pn uint64, frames []wire.Frame) error {
	if r.closed {
		return ErrDiscardPacket
	}
	if r.path == (Path{}) {
		if c.cfg.Role != Server || !c.handshakeConfirmed {
			return ErrDiscardPacket
		}
		r.path = c.paths.incoming
		r.probe = c.newPathProbeLocked(r.path, false)
		if err := c.issuePathCIDLocked(r); err != nil {
			return err
		}
	}
	newest := pn+1 > r.largestNonProbePlusOne && !probingOnly(frames)
	if newest {
		r.largestNonProbePlusOne = pn + 1
	}
	if r.ready {
		c.observeExtraMigrationLocked(r, newest, frames)
	}
	if v := r.probe; v != nil && v.path == c.paths.incoming {
		v.received += uint64(c.paths.datagramSize)
	}
	r.received++
	return nil
}

func (c *Connection) probeExtraLocked(r *mpRoute, now time.Time) error {
	v := r.probe
	if v == nil || r.closed {
		return nil
	}
	if !now.Before(v.expires) {
		if r.ready {
			c.cancelExtraMigrationLocked(r)
		} else {
			c.closeExtraLocked(r, true, 0)
		}
		return nil
	}
	if r.ready {
		if r.ids.peer[v.seq].retired {
			c.cancelExtraMigrationLocked(r)
			return nil
		}
		if v.fullSize {
			if v.local || v.selected {
				return c.promoteExtraMigrationLocked(r)
			}
			return nil
		}
	}
	if now.Before(v.next) || len(v.challenges) >= 8 || len(r.ids.peer) == 0 {
		return nil
	}
	var data [8]byte
	if _, err := rand.Read(data[:]); err != nil {
		return err
	}
	padded := v.local || v.validated || v.sent+1200 <= 3*v.received
	if err := c.sendOnRouteLocked(tlsquic.LevelApplication, []wire.Frame{wire.PathChallengeFrame{Data: data}}, padded, v.path, true, r); err != nil {
		if errors.Is(err, errAmplificationBlocked) {
			v.next = time.Time{} // Retry on new input, not an expired timer.
			return nil
		}
		return err
	}
	v.challenges[data] = padded
	v.next = now.Add(max(200*time.Millisecond, c.currentPTO()))
	return nil
}
func (c *Connection) sendExtraLocked(r *mpRoute, f wire.Frame, pad, probe bool) error {
	return c.sendOnRouteLocked(tlsquic.LevelApplication, []wire.Frame{f}, pad, r.path, probe, r)
}

func (c *Connection) confirmExtraLocked(r *mpRoute, data [8]byte) error {
	v := r.probe
	if r.closed || v == nil {
		return nil
	}
	padded, ok := v.challenges[data]
	if !ok {
		return nil
	}
	delete(v.challenges, data)
	v.validated = true
	if !padded {
		v.next = time.Time{}
		return nil
	}
	if r.ready {
		v.fullSize = true
		return c.probeExtraLocked(r, time.Now())
	}
	r.ready = true
	r.probe = nil
	if err := c.mp.applyStatus(r.id); err != nil {
		return err
	}
	if err := c.issuePathCIDLocked(r); err != nil {
		return err
	}
	return c.sendExtraLocked(r, wire.PingFrame{}, false, true)
}

// Do not schedule on a route until address validation has completed, even if
// PATH_STATUS_AVAILABLE or PATH_STATUS_BACKUP was received before validation.
func (m *multiState) applyStatus(id uint64) error {
	if m.status[id].backup {
		return m.scheduler.SetBackup(multipath.PathID(id))
	}
	return m.scheduler.Validate(multipath.PathID(id))
}

func (c *Connection) closeExtraLocked(r *mpRoute, local bool, code uint64) {
	now := time.Now()
	// Keep routing delayed packets to this connection until three PTOs after
	// the peer's PATH_ABANDON. Dropping routing aliases immediately could
	// cause the server to send spurious stateless resets.
	if !local && r.releaseAt.IsZero() {
		r.releaseAt = now.Add(multiplyDuration(max(c.currentPTO(), r.cc.PTO(recovery.Application, -1)), 3))
	}
	if r.closed {
		return
	}
	r.closed, r.ready = true, false
	r.probe = nil
	r.pn.ackDue = time.Time{}
	_ = c.mp.scheduler.Abandon(multipath.PathID(r.id))
	// The first PATH_ABANDON in either direction requires our own signal.
	// Retransmission is managed by the recovery controller of the live path.
	c.queueAppLocked(wire.PathAbandonFrame{PathID: r.id, ErrorCode: code})
	for _, ev := range r.cc.ResetPath(now) {
		for _, p := range ev.Packets {
			c.requeueLocked(2, p.Frames.Values())
		}
	}
	for seq, e := range r.ids.peer {
		if e.used && !e.retired && c.cfg.OnPeerResetToken != nil {
			c.cfg.OnPeerResetToken(bytes.Clone(e.token), false)
		}
		e.retired = true
		r.ids.peer[seq] = e
	}
	if r.path != (Path{}) && r.path != c.paths.active && (c.paths.candidate == nil || r.path != c.paths.candidate.path) && !c.extraPathInUseLocked(r.path) {
		out := c.out[:0]
		for _, pkt := range c.out {
			if pkt.Path != r.path {
				out = append(out, pkt)
			}
		}
		clear(c.out[len(out):])
		c.out = out
	}
}

func (c *Connection) releaseExtraLocked(r *mpRoute, now time.Time) {
	if r.released || r.releaseAt.IsZero() || now.Before(r.releaseAt) {
		return
	}
	r.released = true
	for _, e := range r.ids.local {
		delete(c.mp.local, string(e.cid))
		if c.cfg.OnLocalCID != nil {
			c.cfg.OnLocalCID(bytes.Clone(e.cid), false)
		}
	}
	// Retain the ID and token indexes to prevent reuse on a different path.
	r.pn = pnSpace{largest: -1}
}

func (c *Connection) ClosePath(id multipath.PathID, code uint64) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mp == nil {
		return multipath.ErrUnsupported
	}
	if c.state != StateEstablished || code > wire.MaxVarInt {
		return multipath.ErrNoPath
	}
	if id == 0 {
		if c.mp.primaryClosed {
			return multipath.ErrNoPath
		}
		if err := c.closePrimaryLocked(true, code); err != nil {
			return err
		}
		return c.flushLocked()
	}
	r := c.mp.routes[uint64(id)]
	if r == nil || r.closed || c.mp.primaryClosed && c.mp.survivor(r.id) == nil {
		return multipath.ErrNoPath
	}
	c.closeExtraLocked(r, true, code)
	return c.flushLocked()
}

func (c *Connection) SetPathBackup(id multipath.PathID, backup bool) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mp == nil {
		return multipath.ErrUnsupported
	}
	if id == 0 && c.mp.primaryClosed {
		return multipath.ErrNoPath
	}
	if id != 0 {
		if r := c.mp.routes[uint64(id)]; r == nil || r.closed {
			return multipath.ErrNoPath
		}
	}
	st := c.mp.status[uint64(id)]
	if st.nextSend > wire.MaxVarInt {
		return errors.New("multipath: exhausted path status sequence numbers")
	}
	c.queueAppLocked(wire.PathStatusFrame{PathID: uint64(id), Sequence: st.nextSend, Backup: backup})
	st.nextSend++
	c.mp.status[uint64(id)] = st
	return c.flushLocked()
}

func (c *Connection) Paths() []multipath.PathInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mp == nil {
		return nil
	}
	c.updateMetricsLocked()
	out := c.mp.scheduler.Paths()
	for i, info := range out {
		if info.ID == 0 {
			out[i].PacketsSent = c.spaces[2].next
			out[i].PacketsReceived = c.spaces[2].count
		} else if r := c.mp.routes[uint64(info.ID)]; r != nil {
			out[i].PacketsSent = r.sent
			out[i].PacketsReceived = r.received
		}
	}
	return out
}

func (c *Connection) updateMetricsLocked() {
	record := func(id multipath.PathID, cc *recovery.Controller) {
		_ = c.mp.scheduler.SetPathMetrics(id, uint64(cc.RTT.Smoothed), uint64(cc.RTT.Latest), uint64(cc.BytesInFlight()))
	}
	record(0, c.recovery)
	for _, r := range c.mp.routes {
		if r.ready {
			record(multipath.PathID(r.id), r.cc)
		}
	}
}

func (c *Connection) handleMultiFrameLocked(level tlsquic.EncryptionLevel, frame wire.Frame) error {
	m := c.mp
	if m == nil || level != tlsquic.LevelApplication {
		return fmt.Errorf("transport: unnegotiated multipath frame %#x", frame.FrameType())
	}
	switch x := frame.(type) {
	case wire.PathAckFrame:
		r := m.routes[x.PathID]
		if x.PathID != 0 && r == nil {
			return errors.New("multipath: ACK for unknown path")
		}
		if r != nil && r.closed {
			return nil
		}
		return c.handleAckLocked(level, 2, wire.AckFrame{LargestAcked: x.LargestAcked, Delay: x.Delay, Ranges: x.Ranges, ECN: x.ECN}, r)
	case wire.PathNewConnectionIDFrame:
		if x.PathID == 0 {
			return c.handleFrameLocked(level, 2, wire.NewConnectionIDFrame{Sequence: x.Sequence, RetirePriorTo: x.RetirePriorTo, ConnectionID: x.ConnectionID, StatelessResetToken: x.StatelessResetToken[:]})
		}
		if r := m.routes[x.PathID]; r != nil {
			return c.receivePathCIDLocked(r, x)
		}
	case wire.PathRetireConnectionIDFrame:
		if x.PathID == 0 {
			if e, ok := c.cids.local[x.Sequence]; ok && bytes.Equal(e.cid, m.dest) {
				return errors.New("multipath: cannot retire containing packet CID")
			}
			return c.handleFrameLocked(level, 2, wire.RetireConnectionIDFrame{Sequence: x.Sequence})
		}
		if r := m.routes[x.PathID]; r != nil {
			if r.closed {
				return nil
			}
			if e, ok := r.ids.local[x.Sequence]; ok && bytes.Equal(e.cid, m.dest) {
				return errors.New("multipath: cannot retire containing packet CID")
			}
			// Before validation, this path may have only one CID. A peer
			// may retire it via another path. Issue the replacement first.
			if _, exists := r.ids.local[x.Sequence]; exists && len(r.ids.local) == 1 {
				if err := c.issuePathCIDLocked(r); err != nil {
					return err
				}
			}
			cid, changed, err := r.ids.retireLocal(x.Sequence)
			if err != nil || !changed {
				return err
			}
			delete(m.local, string(cid))
			if c.cfg.OnLocalCID != nil {
				c.cfg.OnLocalCID(cid, false)
			}
			if r.ready {
				return c.issuePathCIDLocked(r)
			}
			return nil
		}
	case wire.PathAbandonFrame:
		if x.PathID == 0 {
			return c.closePrimaryLocked(false, 0)
		}
		if r := m.routes[x.PathID]; r != nil {
			if r.ready && m.primaryClosed && m.survivor(r.id) == nil {
				c.initiateTransportCloseLocked(0x10, 0, "peer abandoned the only open path")
				return nil
			}
			c.closeExtraLocked(r, false, 0)
			return nil
		}
	case wire.MaxPathIDFrame:
		if x.Maximum < c.peerTP.InitialMaxPathID {
			return errors.New("multipath: invalid MAX_PATH_ID")
		}
		m.peerMax = max(m.peerMax, x.Maximum)
		return c.allocatePathsLocked()
	case wire.PathsBlockedFrame:
		if x.Maximum > c.cfg.TransportParameters.InitialMaxPathID {
			return errors.New("multipath: PATHS_BLOCKED exceeds local limit")
		}
		if x.Maximum < c.cfg.TransportParameters.InitialMaxPathID {
			c.queueAppLocked(wire.MaxPathIDFrame{Maximum: c.cfg.TransportParameters.InitialMaxPathID})
		}
		return nil
	case wire.PathCIDsBlockedFrame:
		if x.PathID == 0 {
			if m.primaryClosed {
				return nil
			}
			if x.NextSequence > c.cids.nextLocal {
				return errors.New("multipath: PATH_CIDS_BLOCKED refers to unissued CID")
			}
			return c.issueReplacementCIDLocked()
		}
		if r := m.routes[x.PathID]; r != nil {
			if !r.closed && x.NextSequence > r.ids.nextLocal {
				return errors.New("multipath: PATH_CIDS_BLOCKED refers to unissued CID")
			}
			return c.issuePathCIDLocked(r)
		}
	case wire.PathStatusFrame:
		r := m.routes[x.PathID]
		if x.PathID != 0 && r == nil {
			return multipath.ErrNoPath
		}
		st := m.status[x.PathID]
		if (x.PathID == 0 && m.primaryClosed) || (r != nil && r.closed) || x.Sequence < st.nextReceive {
			return nil
		}
		st.nextReceive = x.Sequence + 1
		st.backup = x.Backup
		m.status[x.PathID] = st
		if r != nil && !r.ready {
			return nil
		}
		return m.applyStatus(x.PathID)
	}
	return errors.New("multipath: invalid path ID")
}

func (c *Connection) tickMultipathLocked(now time.Time) error {
	if c.mp == nil {
		return nil
	}
	c.releasePrimaryLocked(now)
	for _, r := range c.mp.routes {
		if r.closed {
			c.releaseExtraLocked(r, now)
			continue
		}
		if r.probe != nil {
			if err := c.probeExtraLocked(r, now); err != nil {
				return err
			}
		}
		if !r.ready {
			continue
		}
		r.cc.TickCongestion(now)
		lost, probe := r.cc.OnLossDetectionTimeout(recovery.Application, now)
		c.stats.LostPackets += uint64(len(lost))
		for _, pkt := range lost {
			if c.trace != nil {
				c.trace.Packet("recovery:packet_lost", "1RTT", pkt.Number, uint64(r.id), pkt.Bytes)
			}
			c.requeueLocked(2, pkt.Frames.Values())
		}
		if probe {
			var f wire.Frame = wire.PingFrame{}
			if p, ok := r.cc.ProbePacket(recovery.Application); ok && len(p.Frames.Values()) > 0 {
				if frame, ok := p.Frames.Values()[0].(wire.Frame); ok {
					f = frame
				}
			}
			if err := c.sendExtraLocked(r, f, false, true); err != nil {
				return err
			}
			c.stats.PTOProbes++
		}
	}
	return nil
}

func (c *Connection) flushExtraAcksLocked() error {
	if c.mp == nil || c.state >= StateClosing {
		return nil
	}
	for _, r := range c.mp.routes {
		s := &r.pn
		if !s.ackPending || time.Now().Before(s.ackDue) {
			continue
		}
		a := c.buildAckLocked(2, s)
		f := wire.PathAckFrame{PathID: r.id, LargestAcked: a.LargestAcked, Delay: a.Delay, Ranges: a.Ranges, ECN: a.ECN}
		var err error
		if r.ready {
			err = c.sendExtraLocked(r, f, false, false)
		} else {
			err = c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{f}, false, c.paths.active, false)
		}
		if err != nil {
			return err
		}
		s.ackPending = false
	}
	return nil
}

func (c *Connection) sendScheduledLocked(frame wire.Frame) error {
	c.updateMetricsLocked()
	info, err := c.mp.scheduler.SelectPath()
	if err != nil {
		return err
	}
	r := c.mp.routes[uint64(info.ID)]
	send := func(r *mpRoute) error {
		if r == nil {
			return c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{frame}, false, c.paths.active, false)
		}
		return c.sendExtraLocked(r, frame, false, false)
	}
	err = send(r)
	if !errors.Is(err, errCongestionBlocked) && !errors.Is(err, errPacingBlocked) {
		return err
	}
	for _, p := range c.mp.scheduler.Paths() {
		if p.ID == info.ID || p.State != multipath.PathValidated {
			continue
		}
		err = send(c.mp.routes[uint64(p.ID)])
		if !errors.Is(err, errCongestionBlocked) && !errors.Is(err, errPacingBlocked) {
			break
		}
	}
	return err
}

func (c *Connection) canScheduleLocked(n int) bool {
	now := time.Now()
	if !c.primaryAbandonedLocked() && c.recovery.CanSend(n) && c.recovery.PacingReady(now) {
		return true
	}
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.ready && r.cc.CanSend(n) && r.cc.PacingReady(now) {
				return true
			}
		}
	}
	return false
}
func ackElicits(f wire.Frame) bool {
	switch f.(type) {
	case wire.PaddingFrame, wire.PathAckFrame, wire.AckFrame, *wire.AckFrame, wire.ConnectionCloseFrame:
		return false
	default:
		return true
	}
}

// ExtraPath identifies additional UDP sockets and retired routes for cleanup.
func (c *Connection) ExtraPath(path Path) (id multipath.PathID, closed bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.path == path && !r.closed {
				return multipath.PathID(r.id), false
			}
		}
		for _, r := range c.mp.routes {
			if r.path == path {
				return multipath.PathID(r.id), true
			}
		}
	}
	return 0, c.primaryAbandonedLocked() && path == c.paths.active
}
