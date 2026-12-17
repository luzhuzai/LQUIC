package transport

import (
	"errors"
	"fmt"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// ErrKeyUpdateError is the QUIC KEY_UPDATE_ERROR transport error.
var ErrKeyUpdateError = errors.New("transport: KEY_UPDATE_ERROR")

// keyUpdateState is only accessed under Connection.mu. QUIC has one key phase
// bit for the application packet-number space; the write and read secrets are
// directional, but advance together when either endpoint initiates an update.
type keyUpdateState struct {
	additionalWrites                    map[uint64]wire.AckRange
	responsePath                        uint64
	phase                               bool
	readCurrent, readNext, readPrevious *packetprotection.Keys
	writeCurrent                        *packetprotection.Keys
	readPreviousPhase                   bool
	readPreviousMaxPN                   uint64
	hasPreviousMaxPN                    bool
	readPreviousExpiry                  time.Time
	readCurrentHasPN                    bool
	readCurrentFirstPN                  uint64
	writePhaseHasPacket                 bool
	writePhaseFirstPN                   uint64
	writePhaseLastPN                    uint64
	writePhaseAcked                     bool
	updateCount                         uint64
	lastUpdateAck                       time.Time
	responsePending                     bool
	responsePacketNumber                uint64
}

func (k *keyUpdateState) setRead(keys *packetprotection.Keys) error {
	k.readCurrent = keys
	k.readNext = nil
	if keys != nil {
		next, err := keys.NextOneRTT()
		if err != nil {
			return err
		}
		k.readNext = next
	}
	return nil
}

func (k *keyUpdateState) setWrite(keys *packetprotection.Keys) {
	k.additionalWrites = nil
	k.writeCurrent = keys
	k.writePhaseHasPacket = false
	k.writePhaseAcked = false
}

func (k *keyUpdateState) noteWritePacket(pn uint64) {
	if !k.writePhaseHasPacket {
		k.writePhaseHasPacket = true
		k.writePhaseFirstPN = pn
	}
	k.writePhaseLastPN = pn
}

// Packet numbers on different paths are unrelated. Only accept an ACK
// which intersects this phase's send interval on the acknowledged path.
func (k *keyUpdateState) notePathWrite(path, pn uint64) {
	if k.writePhaseAcked {
		return
	}
	if k.additionalWrites == nil {
		k.additionalWrites = make(map[uint64]wire.AckRange)
	}
	r, ok := k.additionalWrites[path]
	if !ok {
		r.Smallest = pn
	}
	r.Largest = pn
	k.additionalWrites[path] = r
}

func (k *keyUpdateState) noteAck(ranges []wire.AckRange, now time.Time) {
	k.notePathAck(0, ranges, now)
}

func (k *keyUpdateState) notePathAck(path uint64, ranges []wire.AckRange, now time.Time) {
	if k.writePhaseAcked {
		return
	}
	sent, ok := k.additionalWrites[path]
	if path == 0 {
		sent, ok = wire.AckRange{Smallest: k.writePhaseFirstPN, Largest: k.writePhaseLastPN}, k.writePhaseHasPacket
	}
	if !ok {
		return
	}
	for _, r := range ranges {
		if r.Smallest <= sent.Largest && sent.Smallest <= r.Largest {
			k.writePhaseAcked = true
			if k.updateCount != 0 {
				k.lastUpdateAck = now
			}
			return
		}
	}
}

func (k *keyUpdateState) canInitiate(handshakeConfirmed bool, now time.Time, pto time.Duration) error {
	if !handshakeConfirmed {
		return errors.New("transport: key update before handshake confirmation")
	}
	if k.writeCurrent == nil || k.readCurrent == nil || k.readNext == nil {
		return errors.New("transport: application keys are unavailable")
	}
	if !k.writePhaseAcked {
		return errors.New("transport: key update requires an acknowledged packet in the current key phase")
	}
	if k.responsePending {
		return fmt.Errorf("%w: peer update response is not acknowledged yet", ErrKeyUpdateError)
	}
	if k.updateCount > 0 && !k.lastUpdateAck.IsZero() && pto > 0 && now.Before(k.lastUpdateAck.Add(3*pto)) {
		return errors.New("transport: key update is too soon after the previous update acknowledgment")
	}
	return nil
}

func (k *keyUpdateState) advanceRead(boundaryPN uint64, hasBoundary bool, now time.Time, pto time.Duration) error {
	if k.readNext == nil {
		return errors.New("transport: next application read keys are unavailable")
	}
	k.readPrevious = k.readCurrent
	k.readPreviousPhase = k.phase
	k.readPreviousMaxPN = boundaryPN
	k.hasPreviousMaxPN = hasBoundary
	k.readPreviousExpiry = time.Time{}
	if pto > 0 {
		k.readPreviousExpiry = now.Add(3 * pto)
	}
	k.readCurrent = k.readNext
	next, err := k.readCurrent.NextOneRTT()
	if err != nil {
		return err
	}
	k.readNext = next
	k.readCurrentHasPN = false
	k.readCurrentFirstPN = 0
	return nil
}

func (k *keyUpdateState) advanceWrite() error {
	if k.writeCurrent == nil {
		return errors.New("transport: application write keys are unavailable")
	}
	next, err := k.writeCurrent.NextOneRTT()
	if err != nil {
		return err
	}
	k.additionalWrites = nil
	k.writeCurrent = next
	k.writePhaseHasPacket = false
	k.writePhaseFirstPN = 0
	k.writePhaseLastPN = 0
	k.writePhaseAcked = false
	k.updateCount++
	return nil
}

func (k *keyUpdateState) initiate(now time.Time) error {
	// Keep the previous read keys until a packet protected with the new keys
	// is successfully unprotected.
	if err := k.advanceRead(0, false, now, 0); err != nil {
		return err
	}
	if err := k.advanceWrite(); err != nil {
		return err
	}
	k.phase = !k.phase
	return nil
}

// acceptPeerUpdate promotes the receive keys and updates the send keys before
// the triggering packet can be acknowledged, as required by RFC 9001 section 6.2.
func (k *keyUpdateState) acceptPeerUpdate(packetNumber uint64, now time.Time, pto time.Duration) error {
	if k.responsePending {
		return fmt.Errorf("%w: peer updated twice before update acknowledgment", ErrKeyUpdateError)
	}
	previousMax := uint64(0)
	hasPrevious := packetNumber > 0
	if hasPrevious {
		previousMax = packetNumber - 1
	}
	if err := k.advanceRead(previousMax, hasPrevious, now, pto); err != nil {
		return err
	}
	if err := k.advanceWrite(); err != nil {
		return err
	}
	k.phase = !k.phase
	k.readCurrentHasPN = true
	k.readCurrentFirstPN = packetNumber
	k.responsePending = true
	k.responsePacketNumber = packetNumber
	return nil
}

func (k *keyUpdateState) noteReceivedCurrent(pn uint64, now time.Time, pto time.Duration) {
	if !k.readCurrentHasPN {
		k.readCurrentHasPN = true
		k.readCurrentFirstPN = pn
		if k.readPrevious != nil && pn > 0 {
			k.readPreviousMaxPN = pn - 1
			k.hasPreviousMaxPN = true
		}
		if k.readPrevious != nil && k.readPreviousExpiry.IsZero() && pto > 0 {
			k.readPreviousExpiry = now.Add(3 * pto)
		}
	}
}

func (k *keyUpdateState) expirePrevious(now time.Time) {
	if k.readPrevious != nil && !k.readPreviousExpiry.IsZero() && !now.Before(k.readPreviousExpiry) {
		k.readPrevious = nil
		k.hasPreviousMaxPN = false
		k.readPreviousExpiry = time.Time{}
	}
}

func (k *keyUpdateState) noteAckPacketSent(ranges []wire.AckRange) {
	if !k.responsePending {
		return
	}
	for _, r := range ranges {
		if r.Smallest <= k.responsePacketNumber && k.responsePacketNumber <= r.Largest {
			k.responsePending = false
			return
		}
	}
}

func appPTO(c *Connection) time.Duration {
	if c == nil || c.recovery == nil {
		return 0
	}
	pto := c.recovery.PTO(recovery.Application, -1)
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.ready {
				pto = max(pto, r.cc.PTO(recovery.Application, -1))
			}
		}
	}
	return pto
}

// InitiateKeyUpdate starts a locally initiated 1-RTT key update. A current
// phase packet must have been acknowledged, and the handshake must be confirmed.
func (c *Connection) InitiateKeyUpdate() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state >= StateClosing {
		return errors.New("transport: connection is closing")
	}
	return c.initiateKeyUpdateLocked(time.Now())
}

func (c *Connection) initiateKeyUpdateLocked(now time.Time) error {
	pto := appPTO(c)
	if err := c.keyUpdate.canInitiate(c.handshakeConfirmed, now, pto); err != nil {
		return err
	}
	if err := c.keyUpdate.initiate(now); err != nil {
		return err
	}
	c.keysRead[3] = c.keyUpdate.readCurrent
	c.keysWrite[3] = c.keyUpdate.writeCurrent
	c.sealed[3] = 0
	return nil
}

func (c *Connection) openApplicationPacketLocked(packet []byte, pnOffset int) (uint64, []byte, error) {
	k := &c.keyUpdate
	largest := c.spaces[2].largest
	var id uint32
	if c.mp != nil && c.mp.incoming != nil {
		id = uint32(c.mp.incoming.id)
		largest = c.mp.incoming.pn.largest
	}
	now := time.Now()
	k.expirePrevious(now)
	if pnOffset+20 > len(packet) {
		return 0, nil, ErrDiscardPacket
	}
	type candidate struct {
		keys *packetprotection.Keys
		kind uint8
	}
	// NextOneRTT retains the header protection key for every generation.
	// Recover the unprotected header once, and authenticate the original
	// ciphertext under every available payload key before acting on phase.
	if k.readCurrent == nil || pnOffset < 1 || pnOffset+20 > len(c.trialHeader) {
		return 0, nil, ErrDiscardPacket
	}
	trial := c.trialHeader[:pnOffset+20]
	copy(trial, packet)
	pnLen, trunc, err := k.readCurrent.UnprotectHeader(trial, pnOffset, false)
	if err != nil {
		return 0, nil, ErrDiscardPacket
	}
	pn, err := packetprotection.ReconstructPacketNumber(trunc, pnLen, largest)
	if err != nil {
		return 0, nil, ErrDiscardPacket
	}
	start := pnOffset + pnLen
	phase := trial[0]&0x04 != 0
	keys := [...]candidate{{k.readCurrent, 0}, {k.readNext, 1}, {k.readPrevious, 2}}
	var opened []byte
	var kind uint8
	var found bool
	var attempted *packetprotection.Keys
	for _, candidate := range keys {
		if candidate.keys == nil {
			continue
		}
		slot := 0
		if found {
			slot = 1
		}
		attempted = candidate.keys
		dst := c.opened[slot][:0]
		if cap(dst) < len(packet) && len(packet) <= 4096 {
			dst = make([]byte, 0, max(1536, len(packet)))
			c.opened[slot] = dst
		}
		plain, err := candidate.keys.OpenOnPathInto(dst, id, pn, trial[:start], packet[start:])
		if err != nil {
			continue
		}
		// Try every available generation before acting on a successful open.
		// This avoids making the choice of current/next/previous keys observable
		// through an early return on the protected Key Phase bit.
		if found {
			return 0, nil, ErrKeyUpdateError
		}
		found = true
		opened, kind = plain, candidate.kind
	}
	if !found {
		if attempted != nil {
			return 0, nil, c.failedOpenLocked(attempted)
		}
		return 0, nil, ErrDiscardPacket
	}
	switch kind {
	case 0:
		if phase != k.phase {
			return 0, nil, ErrKeyUpdateError
		}
		k.noteReceivedCurrent(pn, now, appPTO(c))
	case 1:
		if phase == k.phase || (largest >= 0 && pn <= uint64(largest)) {
			return 0, nil, ErrKeyUpdateError
		}
		k.responsePath = uint64(id)
		if err := k.acceptPeerUpdate(pn, now, appPTO(c)); err != nil {
			return 0, nil, err
		}
		c.keysRead[3], c.keysWrite[3] = k.readCurrent, k.writeCurrent
		c.sealed[3] = 0
	case 2:
		if phase != k.readPreviousPhase || (c.mp == nil && k.hasPreviousMaxPN && pn > k.readPreviousMaxPN) {
			return 0, nil, ErrKeyUpdateError
		}
	}
	return pn, opened, nil
}
