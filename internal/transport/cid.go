package transport

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

var (
	ErrStatelessReset    = errors.New("transport: peer sent a stateless reset")
	ErrNoSpareCID        = errors.New("transport: no unused peer connection ID")
	errConnectionIDLimit = errors.New("transport: connection ID limit exceeded")
)

// A CID is active until retired, including when it has never been used.
// Only used, active CIDs have stateless reset tokens eligible for matching.
// Retain retired peer CIDs until retirement is acknowledged. Afterward,
// remember the most recent retirements to detect conflicting reissues.
type cidState struct {
	local, peer                          map[uint64]cidEntry
	localByCID, peerByCID                map[string]uint64
	localTokens, peerTokens              map[string]uint64
	nextLocal, localCurrent, peerCurrent uint64
	peerRetirePriorTo                    uint64
	blockedCIDPlusOne                    uint64
	localLimit, peerLimit                uint64
	pendingRetire                        map[uint64]struct{}
	recentRetired                        []uint64
	retiredBefore                        uint64
}
type cidEntry struct {
	cid, token    []byte
	retired, used bool
}

func newCIDState(local, peer []byte, localLimit, peerLimit uint64) *cidState {
	s := &cidState{
		local: make(map[uint64]cidEntry), peer: make(map[uint64]cidEntry),
		localByCID: make(map[string]uint64), peerByCID: make(map[string]uint64),
		localTokens: make(map[string]uint64), peerTokens: make(map[string]uint64),
		localLimit: max(localLimit, 2), peerLimit: max(peerLimit, 2), nextLocal: 1,
		pendingRetire: make(map[uint64]struct{}),
	}
	s.local[0] = cidEntry{cid: bytes.Clone(local)}
	s.peer[0] = cidEntry{cid: bytes.Clone(peer)}
	s.localByCID[string(local)] = 0
	s.peerByCID[string(peer)] = 0
	return s
}

func (s *cidState) activeLocalCount() uint64 { return uint64(len(s.local)) }
func (s *cidState) activePeerCount() uint64 {
	var count uint64
	for _, entry := range s.peer {
		if !entry.retired {
			count++
		}
	}
	return count
}

func (s *cidState) addLocal(cid, token []byte) (uint64, error) {
	if len(cid) == 0 || len(cid) > wire.MaxConnectionIDLen || len(token) != 16 ||
		len(s.local[s.localCurrent].cid) == 0 || s.nextLocal > wire.MaxVarInt {
		return 0, errors.New("transport: invalid local connection ID or reset token")
	}
	if s.activeLocalCount() >= s.peerLimit {
		return 0, errConnectionIDLimit
	}
	if _, ok := s.localByCID[string(cid)]; ok {
		return 0, errors.New("transport: local connection ID reused")
	}
	if _, ok := s.localTokens[string(token)]; ok {
		return 0, errors.New("transport: local stateless reset token reused")
	}
	seq := s.nextLocal
	s.local[seq] = cidEntry{cid: bytes.Clone(cid), token: bytes.Clone(token)}
	s.localByCID[string(cid)] = seq
	s.localTokens[string(token)] = seq
	s.nextLocal++
	return seq, nil
}

func (s *cidState) retirePeer(seq uint64) {
	entry := s.peer[seq]
	entry.retired = true
	s.peer[seq] = entry
	s.pendingRetire[seq] = struct{}{}
	// Sequence numbers below this floor can never be used again, even if
	// their NEW_CONNECTION_ID frame is retransmitted after the ACK.
	s.retiredBefore = max(s.retiredBefore, s.peerRetirePriorTo)
	for {
		e, ok := s.peer[s.retiredBefore]
		if !ok || !e.retired {
			break
		}
		s.retiredBefore++
	}
}

func (s *cidState) ackRetirement(seq uint64) {
	if _, ok := s.pendingRetire[seq]; !ok {
		return
	}
	delete(s.pendingRetire, seq)
	s.recentRetired = append(s.recentRetired, seq)
	if len(s.recentRetired) > 32 {
		old := s.recentRetired[0]
		s.recentRetired = s.recentRetired[1:]
		if old < s.retiredBefore {
			entry := s.peer[old]
			delete(s.peerByCID, string(entry.cid))
			delete(s.peerTokens, string(entry.token))
			delete(s.peer, old)
		}
	}
}

// receiveNewPeer checks the result of retiring and adding IDs before changing
// the pool. RFC 9000 section 5.1.1 allows replacements at the advertised limit.
func (s *cidState) receiveNewPeer(f wire.NewConnectionIDFrame) ([]byte, []uint64, error) {
	if f.RetirePriorTo > f.Sequence || len(f.ConnectionID) == 0 || len(f.ConnectionID) > wire.MaxConnectionIDLen || len(f.StatelessResetToken) != 16 {
		return nil, nil, fmt.Errorf("%w: malformed NEW_CONNECTION_ID", wire.ErrMalformed)
	}
	if len(s.peer[s.peerCurrent].cid) == 0 {
		return nil, nil, errors.New("transport: NEW_CONNECTION_ID with zero-length peer CID")
	}
	existing, seen := s.peer[f.Sequence]
	if seen && (!bytes.Equal(existing.cid, f.ConnectionID) || !bytes.Equal(existing.token, f.StatelessResetToken)) {
		return nil, nil, errors.New("transport: NEW_CONNECTION_ID changed CID or token for an existing sequence")
	}
	if seq, ok := s.peerByCID[string(f.ConnectionID)]; ok && seq != f.Sequence {
		return nil, nil, errors.New("transport: NEW_CONNECTION_ID reused a CID")
	}
	if seq, ok := s.peerTokens[string(f.StatelessResetToken)]; ok && seq != f.Sequence {
		return nil, nil, errors.New("transport: NEW_CONNECTION_ID reused a reset token")
	}

	floor := max(f.RetirePriorTo, s.peerRetirePriorTo)
	var retire []uint64
	var active uint64
	for seq, e := range s.peer {
		if e.retired {
			continue
		}
		if seq < floor {
			retire = append(retire, seq)
		} else {
			active++
		}
	}
	if !seen {
		if f.Sequence < floor || f.Sequence < s.retiredBefore {
			retire = append(retire, f.Sequence)
		} else {
			active++
		}
	}
	if active > s.localLimit || uint64(len(retire)+len(s.pendingRetire)) > 2*s.localLimit {
		return nil, nil, errConnectionIDLimit
	}
	if active == 0 {
		return nil, nil, errors.New("transport: peer retired every active connection ID")
	}
	if !seen {
		s.peer[f.Sequence] = cidEntry{cid: bytes.Clone(f.ConnectionID), token: bytes.Clone(f.StatelessResetToken)}
		s.peerByCID[string(f.ConnectionID)] = f.Sequence
		s.peerTokens[string(f.StatelessResetToken)] = f.Sequence
	}
	s.peerRetirePriorTo = floor
	for _, seq := range retire {
		s.retirePeer(seq)
	}
	// Do not rotate merely because a spare arrived. That would cause both
	// endpoints to send a retirement and replacement on every packet.
	if s.peer[s.peerCurrent].retired {
		next, ok := s.sparePeer()
		if !ok {
			return nil, nil, errors.New("transport: no replacement connection ID available on active path")
		}
		s.peerCurrent = next
	}
	return bytes.Clone(s.peer[s.peerCurrent].cid), retire, nil
}

func (s *cidState) sparePeer() (uint64, bool) {
	var next uint64
	var found bool
	for seq, e := range s.peer {
		if !e.retired && !e.used && seq != s.peerCurrent && (!found || seq < next) {
			next, found = seq, true
		}
	}
	return next, found
}

func (s *cidState) retireLocal(seq uint64) ([]byte, bool, error) {
	if seq >= s.nextLocal || len(s.local[s.localCurrent].cid) == 0 {
		return nil, false, errors.New("transport: RETIRE_CONNECTION_ID references an unissued sequence")
	}
	e, ok := s.local[seq]
	if !ok {
		return nil, false, nil
	} // duplicate retirement
	if len(s.local) == 1 {
		return nil, false, errors.New("transport: peer retired the only active local connection ID")
	}
	delete(s.local, seq)
	delete(s.localByCID, string(e.cid))
	delete(s.localTokens, string(e.token))
	if seq == s.localCurrent {
		for n := range s.local {
			s.localCurrent = n
			break
		}
	}
	return bytes.Clone(e.cid), true, nil
}

func (s *cidState) acceptsLocal(cid []byte) bool {
	_, ok := s.localByCID[string(cid)]
	return ok
}

func (s *cidState) updatePeerLimit(limit uint64) {
	s.peerLimit = max(limit, 2)
}

func (s *cidState) currentLocalCID() []byte {
	return bytes.Clone(s.local[s.localCurrent].cid)
}

func (s *cidState) noteSent(cid []byte, changed func([]byte, bool)) {
	if seq, ok := s.peerByCID[string(cid)]; ok {
		entry := s.peer[seq]
		if !entry.used && !entry.retired {
			entry.used = true
			s.peer[seq] = entry
			if changed != nil && len(entry.token) == 16 {
				changed(bytes.Clone(entry.token), true)
			}
		}
	}
}

func (s *cidState) setPeerParameters(p TransportParameters) error {
	s.updatePeerLimit(p.ActiveConnectionIDLimit)
	if p.HasStatelessResetToken {
		initial := s.peer[0]
		initial.token = bytes.Clone(p.StatelessResetToken)
		s.peer[0] = initial
		s.peerTokens[string(initial.token)] = 0
	}
	if p.HasPreferredAddress {
		cid, token := preferredAddressCID(p.PreferredAddress)
		_, _, err := s.receiveNewPeer(wire.NewConnectionIDFrame{
			Sequence: 1, ConnectionID: cid, StatelessResetToken: token,
		})
		if err != nil {
			return fmt.Errorf("%w: preferred address: %v", ErrTransportParameter, err)
		}
	}
	return nil
}

func preferredAddressCID(v []byte) ([]byte, []byte) {
	// Checked by validateParameters before use.
	end := 25 + int(v[24])
	return v[25:end], v[end:]
}

// DestinationConnectionID returns a snapshot of the CID selected for sending.
func (c *Connection) DestinationConnectionID() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.activeRouteLocked(); r != nil {
		return bytes.Clone(r.ids.peer[r.ids.peerCurrent].cid)
	}
	return bytes.Clone(c.cfg.PeerConnID)
}

// RotateConnectionID switches to an unused destination ID. The retirement
// frame is carried in a packet addressed to the replacement ID.
func (c *Connection) RotateConnectionID() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.activeRouteLocked(); r != nil {
		if r.probe != nil {
			return errors.New("transport: cannot rotate connection ID while validating a path")
		}
		if c.state != StateEstablished {
			return errors.New("transport: connection is not established")
		}
		ids := r.ids
		next, ok := ids.sparePeer()
		if !ok || uint64(len(ids.pendingRetire)) >= 2*ids.localLimit {
			return ErrNoSpareCID
		}
		old := ids.peerCurrent
		e := ids.peer[old]
		ids.retirePeer(old)
		ids.peerCurrent = next
		if c.cfg.OnPeerResetToken != nil && e.used {
			c.cfg.OnPeerResetToken(bytes.Clone(e.token), false)
		}
		c.queueAppLocked(wire.PathRetireConnectionIDFrame{PathID: r.id, Sequence: old})
		return c.flushLocked()
	}
	if err := c.rotateConnectionIDLocked(); err != nil {
		return err
	}
	return c.flushLocked()
}

func (c *Connection) rotateConnectionIDLocked() error {
	if c.state != StateEstablished {
		return errors.New("transport: connection is not established")
	}
	if c.paths.candidate != nil {
		return errors.New("transport: cannot rotate connection ID while validating a path")
	}
	s := c.cids
	next, ok := s.sparePeer()
	if !ok || uint64(len(s.pendingRetire)) >= 2*s.localLimit {
		return ErrNoSpareCID
	}
	old := s.peerCurrent
	s.retirePeer(old)
	s.peerCurrent = next
	c.cfg.PeerConnID = bytes.Clone(s.peer[next].cid)
	c.queueRetirementLocked(old)
	return nil
}

func (c *Connection) queueRetirementLocked(seq uint64) {
	e := c.cids.peer[seq]
	if c.cfg.OnPeerResetToken != nil && e.used && len(e.token) == 16 {
		c.cfg.OnPeerResetToken(bytes.Clone(e.token), false)
	}
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.RetireConnectionIDFrame{Sequence: seq}})
}

func (c *Connection) issueReplacementCIDLocked() error {
	length := len(c.cfg.LocalConnID)
	if length == 0 || c.state >= StateClosing || c.keysWrite[tlsquic.LevelApplication] == nil {
		return nil
	}
	// A peer can advertise a huge limit. Maintain a small pool of spares.
	for c.cids.activeLocalCount() < min(c.cids.peerLimit, 4) {
		var cid []byte
		var err error
		if c.cfg.GenerateConnectionID != nil {
			cid, err = c.cfg.GenerateConnectionID()
		} else {
			cid = make([]byte, length)
			_, err = rand.Read(cid)
		}
		if err != nil {
			return fmt.Errorf("transport: generate connection ID: %w", err)
		}
		if len(cid) != length {
			return errors.New("transport: generated connection ID length differs from initial CID")
		}
		var token [16]byte
		if c.cfg.StatelessResetToken != nil {
			token = c.cfg.StatelessResetToken(cid)
		} else if _, err := rand.Read(token[:]); err != nil {
			return fmt.Errorf("transport: generate stateless reset token: %w", err)
		}
		if err := c.checkLocalPathCIDLocked(cid, token[:]); err != nil {
			return err
		}
		seq, err := c.cids.addLocal(cid, token[:])
		if err != nil {
			return err
		}
		if c.cfg.OnLocalCID != nil {
			c.cfg.OnLocalCID(bytes.Clone(cid), true)
		}
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.NewConnectionIDFrame{
			Sequence: seq, ConnectionID: bytes.Clone(cid), StatelessResetToken: token[:],
		}})
	}
	return nil
}

// HandleStatelessReset checks the whole UDP datagram after a demultiplexer
// fails to associate it with a connection. Call only for the same remote
// address to which the connection has sent packets (RFC 9000 section 10.3.1).
func (c *Connection) HandleStatelessReset(datagram []byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.activeRouteLocked(); r != nil {
		return c.handleStatelessResetFromLocked(datagram, r.path)
	}
	return c.handleStatelessResetFromLocked(datagram, c.paths.active)
}

// HandleStatelessResetFrom checks a reset routed by token against the socket
// and address where the corresponding destination ID has been used.
func (c *Connection) HandleStatelessResetFrom(datagram []byte, path Path) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.handleStatelessResetFromLocked(datagram, path)
}

func (c *Connection) handleStatelessResetFromLocked(datagram []byte, path Path) bool {
	if c.state >= StateDraining || c.cids == nil || len(datagram) < 21 {
		return false
	}
	suffix := datagram[len(datagram)-16:]
	match := 0
	check := func(e cidEntry) {
		if e.used && !e.retired && len(e.token) == 16 {
			match |= subtle.ConstantTimeCompare(e.token, suffix)
		}
	}
	checkPool := func(ids *cidState, active Path, v *pathValidation) {
		if path != active && (v == nil || v.path != path) {
			return
		}
		for seq, e := range ids.peer {
			eligible := path == active
			if v != nil && seq == v.seq {
				// A rebinding probe can share the active CID when no spare
				// exists. A fresh CID used for a probe belongs only to its route.
				eligible = (eligible && seq == ids.peerCurrent) || (path == v.path && v.sent > 0)
			}
			if eligible {
				check(e)
			}
		}
	}
	checkPool(c.cids, c.paths.active, c.paths.candidate)
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if !r.closed && r.path != (Path{}) {
				checkPool(r.ids, r.path, r.probe)
			}
		}
	}
	if match == 0 {
		return false
	}
	c.enterDrainingLocked(time.Now())
	c.closeErr = ErrStatelessReset
	return true
}
