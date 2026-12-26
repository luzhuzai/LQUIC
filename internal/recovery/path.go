package recovery

import (
	"sort"
	"time"
	"weak"

	"github.com/luzhuzai/LQUIC/internal/congestion"
)

// ECNMark is the two-bit IP ECN field. Senders never originate CE.
type ECNMark uint8

const (
	NotECT ECNMark = iota
	ECT1
	ECT0
)

// ECNEnabled permits the endpoint to mark outgoing packets if the socket
// supports ECN. A failed validation disables marking on this entire path.
func (c *Controller) ECNEnabled() bool {
	return !c.ecnDisabled && (c.ecnTrial.validated || c.ecnTrial.sent < 10)
}

// Initially mark at most ten packets. Await positive feedback before
// continuing so that a path dropping every ECT packet remains usable.
type ecnTrial struct {
	sent, lost uint64
	validated  bool
}

// RFC 9000 §13.4.2.1. Only run on ACKs that advance Largest Acknowledged.
// Counters are cumulative per packet number space, not per path.
func (c *Controller) processECN(d *detector, counts *ECNCounts, newly ECNCounts, sentAt, now time.Time, flight int) {
	if c.ecnDisabled {
		return
	}
	marked := newly.ECT0 + newly.ECT1
	if counts == nil {
		c.ecnDisabled = marked != 0
		return
	}
	prev := d.lastECN
	sent := d.sentECN
	if counts.ECT0 < prev.ECT0 || counts.ECT1 < prev.ECT1 || counts.CE < prev.CE ||
		counts.ECT0 > sent.ECT0 || counts.ECT1 > sent.ECT1 ||
		counts.CE > (sent.ECT0-counts.ECT0)+(sent.ECT1-counts.ECT1) {
		c.ecnDisabled = true
		return
	}
	ce := counts.CE - prev.CE
	a, b := counts.ECT0-prev.ECT0, counts.ECT1-prev.ECT1
	if a+ce < newly.ECT0 || b+ce < newly.ECT1 || a+b+ce < marked {
		c.ecnDisabled = true
		return
	}
	d.lastECN = *counts
	if marked > 0 {
		c.ecnTrial.validated = true
	}
	if sentAt.IsZero() || (c.bbr == nil && ce == 0) {
		return
	}
	if c.auto != nil && ce > 0 {
		// Apply the CE reduction exactly once, through NewReno below.
		c.returnToNewReno(now)
	}
	if c.bbr != nil {
		c.bbr.OnECN(sentAt, now, ce, a+b+ce)
		c.syncBBR()
	} else {
		c.onCongestionEvent(sentAt, now, flight)
	}
}

// Preserve a bounded timestamp and mark history for late acknowledgments.
// Packet protection and retransmission data are never retained here.
const maxAuxiliary = 1024

// Late feedback needs a timestamp and delivery metadata, but never
// references a STREAM payload or the retransmission queue.
type latePacket struct {
	Number          uint64
	sentAt          time.Time
	historyID       uint64
	ecn             ECNMark
	eliciting, auto bool
}

func (d *detector) remember(p SentPacket) {
	if len(d.auxiliary) == maxAuxiliary {
		copy(d.auxiliary, d.auxiliary[maxAuxiliary/2:])
		d.auxiliary = d.auxiliary[:maxAuxiliary/2]
	}
	if len(d.auxiliary) == 0 || p.Number > d.auxMax {
		d.auxMax = p.Number
	}
	d.auxiliary = append(d.auxiliary, latePacket{Number: p.Number, sentAt: p.SentAt, historyID: p.historyID,
		ecn: p.ECN, eliciting: p.AckEliciting, auto: autoSample(p)})
}

// Only delivery and eliciting-loss events matter for persistent congestion.
// The time-ordered ring spans all three number spaces. Timestamps are
// needed only after a loss, when the packet supplies its original send
// time. Keep them separately to avoid retaining thousands of time.Time
// values on every loss-free connection.
type historyEvent uint64

const (
	historyLimit                  = 4096
	historyPending   historyEvent = 0
	historyLost      historyEvent = 1
	historyDelivered historyEvent = 2
)

// Two bits per transmission, with 32 slots per word. Sequence numbers
// start at one, and each slot is cleared before reuse.
type packetHistory [historyLimit / 32]uint64

func (h *packetHistory) get(id uint64) historyEvent {
	slot := (id - 1) % historyLimit
	return historyEvent(h[slot/32] >> (2 * (slot % 32)) & 3)
}

func (h *packetHistory) set(id uint64, state historyEvent) {
	slot := (id - 1) % historyLimit
	shift := 2 * (slot % 32)
	h[slot/32] = h[slot/32]&^(3<<shift) | uint64(state)<<shift
}

func (c *Controller) track(p *SentPacket) {
	if !c.RTT.Initialized {
		return
	}
	if c.history == nil {
		c.history = new(packetHistory)
	}
	c.historySeq++
	p.historyID = c.historySeq
	if p.historyID > historyLimit {
		if c.history.get(p.historyID) == historyLost {
			delete(c.lossTimes, p.historyID-historyLimit)
		}
		c.history.set(p.historyID, historyPending)
	}
}

// IDs are assigned without gaps. A late ACK must never update the newer
// packet occupying the same slot after wraparound.
func (c *Controller) tracked(id uint64) bool {
	return id != 0 && id <= c.historySeq && c.historySeq-id < historyLimit
}

func (c *Controller) noteDelivery(id uint64) {
	if c.tracked(id) {
		if c.history.get(id) == historyLost {
			delete(c.lossTimes, id)
		}
		c.history.set(id, historyDelivered)
	}
}

func (c *Controller) checkPersistentCongestion(lost []SentPacket, now time.Time) {
	eligible := false
	for _, p := range lost {
		if !p.AckEliciting {
			continue
		}
		if c.tracked(p.historyID) && c.history.get(p.historyID) != historyDelivered {
			if c.lossTimes == nil {
				c.lossTimes = make(map[uint64]time.Time)
			}
			c.lossTimes[p.historyID] = p.SentAt
			c.history.set(p.historyID, historyLost)
			eligible = true
		}
	}
	if !eligible {
		return
	}
	base := addDurationSaturated(c.RTT.Smoothed, max(c.granularity, multiplyDurationSaturated(c.RTT.Variance, 4)))
	duration := multiplyDurationSaturated(addDurationSaturated(base, c.maxAckDelay), 3)
	var first time.Time
	for seq := c.historySeq - min(c.historySeq, historyLimit) + 1; seq <= c.historySeq; seq++ {
		e := c.history.get(seq)
		if e == historyDelivered {
			first = time.Time{}
		}
		if e != historyLost || seq <= c.lastPersistent {
			continue
		}
		if first.IsZero() {
			first = c.lossTimes[seq]
			continue
		}
		if c.lossTimes[seq].Sub(first) <= duration {
			continue
		}
		c.lastPersistent = seq
		if c.auto != nil {
			c.returnToNewReno(now)
		}
		c.RTT.Min = c.RTT.Latest
		c.Congestion.recoveryStart = now
		c.Congestion.Window = saturatingMulInt(c.Congestion.MSS, 2)
		c.avoidanceRemainder = 0
		if c.bbr != nil {
			c.bbr.OnPersistentCongestion()
		}
		if c.cubic != nil {
			*c.cubic = congestion.Cubic{}
		}
		return
	}
}

// SetMaxAckDelay installs the authenticated peer transport parameter.
func (c *Controller) SetMaxAckDelay(delay time.Duration) {
	c.maxAckDelay = max(0, delay)
	c.RTT.MaxAckDelay = c.maxAckDelay
}

// ResetPath starts a fresh RTT/congestion model after migration. Old sent
// ranges remain valid for delayed ACKs. The caller can reschedule the frames
// returned below, without charging the old path's losses to the new one.
func (c *Controller) ResetPath(now time.Time) []LossEvent {
	c.idleFlight = weak.Pointer[[]SentPacket]{}
	var events []LossEvent
	for i := range c.spaces {
		d := &c.spaces[i]
		event := LossEvent{Space: Space(i)}
		for _, p := range d.sent {
			if p.Retransmittable {
				event.Packets = append(event.Packets, p)
			}
		}
		if len(event.Packets) > 0 {
			sort.Slice(event.Packets, func(i, j int) bool { return event.Packets[i].Number < event.Packets[j].Number })
			events = append(events, event)
		}
		d.clearFlight()
		d.auxiliary = nil
		d.lastAckElicit = time.Time{}
	}
	init := New(c.Congestion.MSS, c.maxAckDelay)
	c.RTT, c.Congestion = init.RTT, init.Congestion
	c.ptoCount, c.avoidanceRemainder = 0, 0
	c.ecnDisabled, c.appLimited = false, false
	c.ecnTrial, c.pacer = ecnTrial{}, pacer{}
	c.nextPacingTime, c.lastTimeout = time.Time{}, time.Time{}
	c.history, c.historySeq, c.lastPersistent = nil, 0, 0
	c.lossTimes = nil
	if c.auto != nil {
		*c.auto = autoControl{}
		c.bbr = nil
	}
	if c.cubic != nil {
		*c.cubic = congestion.Cubic{}
	}
	if c.bbr != nil {
		c.bbr.ResetPath(now)
		c.syncBBR()
	}
	return events
}
