package transport

import (
	"errors"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Discovery is conservative on migration. Only ACKs of explicitly padded
// PING probes increase the protected UDP payload size. Keep unreliable
// DATAGRAM admission at the original size so fallback cannot strand it.
type mtuState struct {
	confirmed, upper, testing int
	pn                        uint64
	retry                     time.Time
	loss, jumboLoss           mtuLoss
	sending, triedLarge       bool
}

const (
	standardPayload  = 1452
	largePayload     = packetbuf.Size
	blackHoleFlights = 3
)

// A queue overflow can lose a whole flight, reported over several ACKs
// and timers. Count another failure only for data sent after we learned
// about the previous one.
type mtuLoss struct {
	last, nextFlight uint64
	flights          int
}

func (l *mtuLoss) observe(pn, next uint64, acked bool) {
	if pn <= l.last {
		return // reordered feedback cannot supersede newer evidence
	}
	l.last = pn
	if acked {
		l.flights = 0
	} else if pn >= l.nextFlight {
		l.flights++
		l.nextFlight = next
	}
}

func (c *Connection) packetLimit() int {
	// A reduced congestion window must still be able to send a segment
	// after a loss. The smaller size has already passed path validation.
	if c.mtu.confirmed > standardPayload && c.recovery.Congestion.Window < c.mtu.confirmed {
		return max(c.cfg.MaxDatagramSize, standardPayload)
	}
	return max(c.cfg.MaxDatagramSize, c.mtu.confirmed)
}

// Only probe beyond an ordinary Ethernet payload after that size has
// been acknowledged and the application is filling successive packets.
// DF support is a prerequisite for DiscoverMTU. Never infer the path
// limit from the local interface or the remote IP address.
func (c *Connection) bulkPending() bool {
	for i, q := range c.pending {
		if i >= 8 {
			return false
		}
		if f, ok := outgoingStream(q.frame); ok && len(f.Data) >= 1200 && q.level == tlsquic.LevelApplication {
			if i+1 == len(c.pending) {
				return false
			}
			next, ok := outgoingStream(c.pending[i+1].frame)
			return ok && c.pending[i+1].level == tlsquic.LevelApplication && f.StreamID == next.StreamID && len(next.Data) >= 1200
		}
	}
	return false
}
func (c *Connection) streamPayload(id uint64) int {
	// The current route is checked again on retransmission and PTO.
	return c.streamPayloadBase() - wire.VarIntLen(id)
}
func (c *Connection) streamPayloadBase() int {
	limit := c.packetLimit()
	reserved := limit - 1 - wire.MaxConnectionIDLen - 4 - 16 - 1 - 8 - 4
	if limit > standardPayload || c.mp != nil || c.paths.candidate != nil ||
		!c.handshakeConfirmed || c.state != StateEstablished || c.scheduler == nil {
		return reserved
	}
	// The stable short header fixes the DCID, and the STREAM length here
	// fits in two bytes. Keep the widest PN and offset. Spend header
	// savings only up to the current block class, even for a one-byte ID.
	// fitStreamLocked can still split queued data on migration or loss.
	route := limit - 1 - len(c.cfg.PeerConnID) - 4 - 16 - 1 - 8 - 2
	room := wire.StreamBlockRoom(reserved - 1)
	// The queue publishes one base for all IDs. At a size-class
	// boundary a wider ID may still use the next smaller block.
	if wire.StreamBlockRoom(reserved-8) != room {
		return reserved
	}
	return min(route, room+1)
}
func (c *Connection) probeMTULocked() error {
	m := &c.mtu
	if !c.cfg.DiscoverMTU || c.mp != nil || !c.handshakeConfirmed || c.state != StateEstablished || c.paths.candidate != nil || m.testing != 0 || len(c.pending) == 0 {
		return nil
	}
	if m.upper == 0 {
		m.upper = min(standardPayload, int(c.peerTP.MaxUDPPayloadSize))
	}
	if m.confirmed == standardPayload && !m.triedLarge && c.peerTP.MaxUDPPayloadSize > standardPayload && c.bulkPending() {
		m.upper = min(largePayload, int(c.peerTP.MaxUDPPayloadSize))
		m.triedLarge = true
	}
	if m.upper <= max(c.cfg.MaxDatagramSize, m.confirmed) || time.Now().Before(m.retry) {
		return nil
	}
	target := m.upper
	if !c.recovery.CanSend(target) || !c.recovery.PacingReady(time.Now()) {
		return nil
	}
	pn := c.spaces[2].next
	padding := target - 1 - len(c.cfg.PeerConnID) - packetNumberLen(pn, c.largestAcked[2]) - 16 - 1
	m.sending = true
	err := c.sendFramesLocked(tlsquic.LevelApplication, []wire.Frame{wire.PingFrame{}, wire.PaddingFrame{Length: uint64(padding)}}, false)
	m.sending = false
	if errors.Is(err, errAmplificationBlocked) || errors.Is(err, errPacingBlocked) || errors.Is(err, errCongestionBlocked) {
		return nil
	}
	if err == nil {
		m.pn, m.testing = pn, target
		c.stats.MTUProbes++
	}
	return err
}
func (c *Connection) mtuResult(p recovery.SentPacket, acked bool) {
	m := &c.mtu
	if p.MTUProbe {
		if p.Number != m.pn || m.testing == 0 {
			return
		}
		if acked {
			m.confirmed = m.testing
			// The larger probe may be acknowledged after newer data.
			m.loss = mtuLoss{last: max(m.loss.last, p.Number)}
			m.jumboLoss = mtuLoss{last: p.Number}
		} else {
			c.stats.MTUProbeLosses++
			switch {
			case m.testing > standardPayload:
				m.upper = m.confirmed
			case m.testing > 1350:
				m.upper = 1350
			case m.testing > 1280:
				m.upper = 1280
			default:
				m.upper = 1200
			}
			m.retry = time.Now().Add(c.currentPTO())
		}
		m.testing = 0
		return
	}
	if m.confirmed == 0 || p.Bytes <= max(1200, c.cfg.MaxDatagramSize) {
		return
	}
	// Only a newly acknowledged packet of the relevant size proves
	// delivery. In particular, a reduced congestion window may let
	// standard packets through while every larger packet is lost.
	m.loss.observe(p.Number, c.spaces[2].next, acked)
	if p.Bytes > standardPayload {
		m.jumboLoss.observe(p.Number, c.spaces[2].next, acked)
	}
}
func (c *Connection) checkBlackHole() {
	m := &c.mtu
	if m.confirmed != 0 && (max(m.loss.flights, m.jumboLoss.flights) >= blackHoleFlights || c.recovery.PTOCount() >= 2) {
		c.mtu = mtuState{retry: time.Now().Add(30 * time.Second)}
		c.stats.MTUFallbacks++
	}
}

// PacketTooLarge handles a local EMSGSIZE indication. Recovery still
// owns all unsent frames. Never reseal a packet with the same number.
func (c *Connection) PacketTooLarge(path Path, size int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.cfg.DiscoverMTU || path != c.paths.active || size <= 1200 {
		return false
	}
	if size == c.mtu.testing && size > standardPayload && c.mtu.confirmed == standardPayload {
		// A locally rejected exploratory probe does not invalidate the
		// smaller size. Its recovery record will be retired as a probe.
		c.mtu.testing = 0
		c.mtu.upper = c.mtu.confirmed
		c.stats.MTUProbeLosses++
		return true
	}
	c.mtu = mtuState{retry: time.Now().Add(30 * time.Second)}
	c.stats.MTUFallbacks++
	return true
}

// Recheck after a path fallback or CID change. Only the tail retains FIN.
func (c *Connection) fitStreamLocked(i int) {
	f, ok := outgoingStream(c.pending[i].frame)
	if !ok || c.pending[i].level != tlsquic.LevelApplication {
		return
	}
	n := c.streamPayload(f.StreamID)
	if len(f.Data) <= n {
		return
	}
	f.Detach()
	tail := f
	tail.Offset += uint64(n)
	tail.Data = f.Data[n:]
	f.Data, f.Fin, f.Length = f.Data[:n], false, true
	c.pending[i].frame = f
	c.pending = insertQueuedFrame(c.pending, i+1, queuedFrame{level: tlsquic.LevelApplication, frame: tail})
}

// DisableMTUDiscovery falls back to the configured size if a new socket
// cannot prohibit fragmentation. Outstanding data is split on retransmit.
func (c *Connection) DisableMTUDiscovery() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cfg.DiscoverMTU = false
	c.mtu = mtuState{}
}
