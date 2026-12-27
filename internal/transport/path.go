package transport

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Path identifies a UDP route. IPv4 addresses should be unmapped.
type Path struct{ Local, Remote netip.AddrPort }
type OutboundDatagram struct {
	Path    Path
	Data    []byte
	ECN     uint8
	closing bool
	trace   *sendTrace
}

type pathValidation struct {
	path                                 Path
	seq                                  uint64
	local, validated, fullSize, selected bool
	received, sent                       uint64
	next, expires                        time.Time
	challenges                           map[[8]byte]bool
}

type pathState struct {
	active, incoming       Path
	candidate              *pathValidation
	datagramSize           int
	ecn                    uint8
	largestNonProbePlusOne uint64
}

func (c *Connection) ActivePath() Path {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.activeRouteLocked(); r != nil {
		return r.path
	}
	return c.paths.active
}

func (c *Connection) DrainPathDatagrams() []OutboundDatagram {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.out
	c.out = nil
	return out
}

func (c *Connection) PathPending(path Path) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paths.candidate != nil && c.paths.candidate.path == path || c.extraMigrationLocked(path) != nil
}

func isPreferred(tp TransportParameters, addr netip.AddrPort) bool {
	if !tp.HasPreferredAddress || len(tp.PreferredAddress) < 24 {
		return false
	}
	b := tp.PreferredAddress
	if addr.Addr().Is4() {
		return netip.AddrFrom4([4]byte(b[:4])) == addr.Addr() && binary.BigEndian.Uint16(b[4:6]) == addr.Port()
	}
	return netip.AddrFrom16([16]byte(b[6:22])) == addr.Addr() && binary.BigEndian.Uint16(b[22:24]) == addr.Port()
}

// StartPathValidation probes a fresh client socket without moving application
// traffic until a matching response is authenticated (RFC 9000 sections 8-9).
func (c *Connection) StartPathValidation(path Path) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.primaryAbandonedLocked() || c.cfg.Role != Client || c.state != StateEstablished || !c.handshakeConfirmed {
		return errors.New("transport: migration requires a confirmed client handshake")
	}
	if !path.Local.IsValid() || !path.Remote.IsValid() || path == c.paths.active || c.paths.candidate != nil || c.extraPathInUseLocked(path) {
		return errors.New("transport: invalid or concurrent migration")
	}
	preferred := isPreferred(c.peerTP, path.Remote)
	if !preferred && (c.peerTP.DisableActiveMigration || path.Remote != c.paths.active.Remote) {
		return errors.New("transport: migration to this address is disabled")
	}
	v := c.newValidationLocked(path, true)
	if v.seq == c.cids.peerCurrent {
		c.requestPathCIDLocked(0, c.cids)
		return ErrNoSpareCID
	}
	c.paths.candidate = v
	if err := c.probePathLocked(time.Now()); err != nil {
		c.abandonPathLocked()
		return err
	}
	return nil
}

// AbandonPath returns false if the switch already succeeded.
func (c *Connection) AbandonPath(path Path) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if v := c.paths.candidate; v != nil && v.path == path {
		c.abandonPathLocked()
	}
	if r := c.extraMigrationLocked(path); r != nil {
		c.cancelExtraMigrationLocked(r)
	}
	return c.paths.active != path && !c.extraPathInUseLocked(path)
}

func (c *Connection) abandonPathLocked() {
	v := c.paths.candidate
	c.paths.candidate = nil
	if e, ok := c.cids.peer[v.seq]; ok && !e.retired && e.used && v.seq != c.cids.peerCurrent {
		c.cids.retirePeer(v.seq)
		c.queueRetirementLocked(v.seq)
	}
}

func (c *Connection) newValidationLocked(path Path, local bool) *pathValidation {
	seq, ok := c.cids.sparePeer()
	if !ok {
		seq = c.cids.peerCurrent
	}
	return &pathValidation{path: path, seq: seq, local: local, expires: time.Now().Add(multiplyDuration(max(time.Second, c.currentPTO()), 3)), challenges: make(map[[8]byte]bool)}
}

func (c *Connection) probePathLocked(now time.Time) error {
	v := c.paths.candidate
	if v == nil {
		return nil
	}
	if !now.Before(v.expires) || c.cids.peer[v.seq].retired {
		c.abandonPathLocked()
		return nil
	}
	if v.fullSize || now.Before(v.next) || len(v.challenges) >= 8 {
		return nil
	}
	var data [8]byte
	if _, err := rand.Read(data[:]); err != nil {
		return err
	}
	padded := v.local || v.validated || v.sent+1200 <= 3*v.received
	err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PathChallengeFrame{Data: data}}, padded, v.path, true)
	if errors.Is(err, errAmplificationBlocked) {
		v.next = time.Time{} // Retry on new input, not an expired timer.
		return nil
	}
	if err != nil {
		return err
	}
	v.challenges[data] = padded
	v.next = now.Add(max(200*time.Millisecond, c.currentPTO()))
	return nil
}

func probingOnly(frames []wire.Frame) bool {
	for _, f := range frames {
		switch f.(type) {
		case wire.PaddingFrame, wire.PathChallengeFrame, wire.PathResponseFrame, wire.NewConnectionIDFrame:
		default:
			return false
		}
	}
	return true
}

// Only authenticated, previously unseen packets can create a candidate.
// Delayed non-probing packets must not undo a newer migration.
func (c *Connection) observePathLocked(pn uint64, frames []wire.Frame) error {
	p := &c.paths
	newest := pn+1 > p.largestNonProbePlusOne && !probingOnly(frames)
	if newest {
		p.largestNonProbePlusOne = pn + 1
	}
	if p.incoming == p.active {
		if newest && p.candidate != nil && !p.candidate.local {
			p.candidate.selected = false
		}
		return nil
	}
	if p.candidate == nil {
		if c.cfg.Role != Server || !c.handshakeConfirmed {
			return ErrDiscardPacket
		}
		p.candidate = c.newValidationLocked(p.incoming, false)
	}
	v := p.candidate
	if v.path != p.incoming {
		return ErrDiscardPacket
	}
	v.received += uint64(p.datagramSize)
	if newest {
		v.selected = true
	}
	return nil
}

func (c *Connection) respondOnPathLocked(data [8]byte) error {
	if c.keysWrite[tlsquic.LevelApplication] == nil {
		return nil
	}
	p := &c.paths
	padded := true
	if v := p.candidate; v != nil && p.incoming == v.path && !v.local && !v.validated {
		padded = v.sent+1200 <= 3*v.received
	}
	err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PathResponseFrame{Data: data}}, padded, p.incoming, true)
	if errors.Is(err, errAmplificationBlocked) {
		return nil
	}
	return err
}

func (c *Connection) validateResponseLocked(data [8]byte) {
	v := c.paths.candidate
	if v == nil {
		return
	}
	// A response can arrive on any path. Its token identifies the probe route.
	if padded, ok := v.challenges[data]; ok {
		delete(v.challenges, data)
		v.validated = true
		v.fullSize = v.fullSize || padded
		v.next = time.Time{}
	}
}

func (c *Connection) finishPathLocked() error {
	v := c.paths.candidate
	if v == nil {
		return nil
	}
	if !v.fullSize || (!v.local && !v.selected) || c.cids.peer[v.seq].retired {
		return c.probePathLocked(time.Now())
	}
	old := c.paths.active
	c.mtu = mtuState{}
	c.bulk = nil
	c.paths.active, c.paths.candidate = v.path, nil
	if old.Remote.Addr() != v.path.Remote.Addr() || old.Local.Addr() != v.path.Local.Addr() {
		for _, ev := range c.recovery.ResetPath(time.Now()) {
			for _, pkt := range ev.Packets {
				c.requeueLocked(int(ev.Space), pkt.Frames.Values())
			}
		}
	}
	if seq := c.cids.peerCurrent; seq != v.seq {
		c.cids.peerCurrent = v.seq
		c.cfg.PeerConnID = bytes.Clone(c.cids.peer[v.seq].cid)
		c.cids.retirePeer(seq)
		c.queueRetirementLocked(seq)
	}
	if v.local {
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.PingFrame{}})
	}
	return nil
}

const packetCapacity = packetbuf.PathSize

// Concurrent UDP writes can own the previous batch while the connection
// composes its next one. Reuse a vector without growing per-connection caches.
const (
	batchSlots = 16
	bulkSlots  = 2 * batchSlots
)

// Bulk turns can be in the UDP writer and the composer simultaneously.
// Give each its own full turn instead of growing a half turn on packet 17.
var bulkBatches = sync.Pool{New: func() any { return new([bulkSlots]OutboundDatagram) }}

var outboundBatches = sync.Pool{New: func() any { return new([batchSlots]OutboundDatagram) }}

// Match storage to the longest turn that could follow. An early drain
// still returns the entire vector. Tiny writes keep using the local spare.
func (c *Connection) startBatchLocked() {
	if c.scheduler != nil {
		n, room := len(c.pending), cap(c.spareBatch)
		switch {
		case n > batchSlots && room < bulkSlots:
			c.out = bulkBatches.Get().(*[bulkSlots]OutboundDatagram)[:0]
			return
		case n >= batchSlots && room < batchSlots:
			c.out = outboundBatches.Get().(*[batchSlots]OutboundDatagram)[:0]
			return
		}
	}
	c.out, c.spareBatch = c.spareBatch, nil
}

// ReleaseBatch is exclusively for managed endpoints after the last UDP
// write or abandonment. Public DrainPathDatagrams callers own their data.
func ReleaseBatch(c *Connection, batch []OutboundDatagram) {
	if batch = recyclePackets(batch); len(batch) != 0 {
		c.mu.Lock()
		c.keepBatchLocked(batch)
		c.mu.Unlock()
	}
}

// Finish rearms the alarm and returns buffers after synchronous writes.
// For queued writes pass nil here. The sender calls ReleaseBatch on completion.
func (s *Scheduler) Finish(c *Connection, batch []OutboundDatagram) (ConnState, bool) {
	batch = recyclePackets(batch)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.keepBatchLocked(batch)
	if s != nil && c.state != StateClosed {
		s.rearmLocked(c)
	}
	return c.state, c.mp != nil
}

// The UDP writer can return full-sized vectors without waiting behind
// the next turn. The caller retains ownership only of the returned slice.
func recyclePackets(batch []OutboundDatagram) []OutboundDatagram {
	for i := range batch {
		b := batch[i].Data
		if cap(b) == packetCapacity {
			packetbuf.PutPath((*[packetCapacity]byte)(b[:packetCapacity]))
		} else if cap(b) == largePayload {
			packetbuf.Put((*[largePayload]byte)(b[:largePayload]))
		}
	}
	clear(batch)
	if cap(batch) == bulkSlots {
		clear(batch[len(batch):cap(batch)])
		bulkBatches.Put((*[bulkSlots]OutboundDatagram)(batch[:bulkSlots]))
		return nil
	}
	return batch
}

func (c *Connection) keepBatchLocked(batch []OutboundDatagram) {
	// A queued writer can finish after abortStreamsLocked drops the spare.
	if c.state < StateClosing && len(batch) > 0 && cap(batch) <= 256 && cap(batch) > cap(c.spareBatch) {
		c.spareBatch = batch[:0]
	} else if cap(batch) == batchSlots {
		clear(batch[len(batch):cap(batch)])
		outboundBatches.Put((*[batchSlots]OutboundDatagram)(batch[:batchSlots]))
	}
}

// Drain takes the active path and the output batch as one snapshot.
func (s *Scheduler) Drain(c *Connection) (Path, []OutboundDatagram) {
	c.mu.Lock()
	defer c.mu.Unlock()
	active := c.paths.active
	if r := c.activeRouteLocked(); r != nil {
		active = r.path
	}
	batch := c.out
	c.out = nil
	return active, batch
}
