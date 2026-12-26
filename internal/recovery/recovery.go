// Package recovery implements QUIC loss detection and selectable congestion
// control for RFC 9002. It deliberately knows nothing about wire
// encoding: the transport supplies acknowledged packet-number ranges and uses
// lost packets to reschedule frames.
package recovery

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"time"
	"weak"

	"github.com/luzhuzai/LQUIC/internal/congestion"
	"github.com/luzhuzai/LQUIC/internal/protocol"
)

var (
	ErrInvalidAck         = errors.New("quic recovery: invalid ACK ranges")
	ErrAckForUnsentPacket = errors.New("quic recovery: ACK covers an unsent packet number")
	ErrInvalidSentPacket  = errors.New("quic recovery: invalid or duplicate sent packet")
	ErrBBRAlreadyStarted  = errors.New("quic recovery: BBR must be selected before packet history begins")
	ErrBBRAlreadyEnabled  = errors.New("quic recovery: BBR is already enabled")
)

type Space uint8

const (
	Initial Space = iota
	Handshake
	Application
)

// Range is an inclusive packet-number interval.
type Range = protocol.PacketRange

// SentPacket records the recovery-relevant state for a sent QUIC packet.
// Frames is opaque to this package and is returned when the packet is lost.
type SentPacket struct {
	SentAt          time.Time
	Frames          []any
	Number          uint64
	historyID       uint64
	Bytes           int
	ECN             ECNMark
	Early           bool // 0-RTT shares its packet number space with 1-RTT.
	MTUProbe        bool
	AppLimited      bool
	AckEliciting    bool
	InFlight        bool
	Retransmittable bool
}

type LossEvent struct {
	Space   Space
	Packets []SentPacket
}

// RTTStats follows the smoothed RTT / variance estimator in RFC 9002.
type RTTStats struct {
	Latest      time.Duration
	Smoothed    time.Duration
	Variance    time.Duration
	Min         time.Duration
	MaxAckDelay time.Duration
	Initialized bool
}

// Congestion is a NewReno controller with QUIC's packet accounting rules.
type Congestion struct {
	MSS             int
	Window          int
	SlowStartThresh int
	BytesInFlight   int
	recoveryStart   time.Time
}

type detector struct {
	// sent is a window into storage, in increasing packet number order.
	sent, storage        []SentPacket
	latest, earliestLoss time.Time
	latestPN             uint64
	lossPending          bool
	sentRanges           []Range
	largestSent          uint64
	hasSent              bool
	largestAcked         uint64
	hasAcked             bool
	lastAckElicit        time.Time
	lastECN              ECNCounts
	sentECN              ECNCounts
	auxiliary            []latePacket
	auxMax               uint64
}

// Controller owns packet history, RTT estimates, loss detection, PTO state,
// and congestion control for all three QUIC packet number spaces. NewReno is
// selected by default. Select a fixed controller or automatic policy before sending.
type Controller struct {
	RTT                        RTTStats
	Congestion                 Congestion
	spaces                     [3]detector
	idleFlight                 weak.Pointer[[]SentPacket] // reusable application storage, never packet state
	maxAckDelay                time.Duration
	granularity                time.Duration
	handshakeConfirmed         bool
	ptoCount                   uint32
	isClient                   bool
	peerAddressValidated       bool
	appLimited                 bool
	history                    *packetHistory
	lossTimes                  map[uint64]time.Time
	historySeq, lastPersistent uint64
	ecnDisabled                bool
	reno                       bool
	cubic                      *congestion.Cubic
	lastTimeout                time.Time
	avoidanceRemainder         int
	bbr                        *congestion.Controller
	auto                       *autoControl
	nextPacingTime             time.Time
	pacer                      pacer
	ecnTrial                   ecnTrial
}

// EnableBBR selects BBRv1 before packet history starts. NewReno remains the
// default when this method is not called. The selection is connection-wide,
// covering all packet-number spaces.
func (c *Controller) EnableBBR(config congestion.Config) error {
	return c.enableBBR(config, false)
}

// EnableBBRv2 selects the loss- and ECN-aware bandwidth probing model.
func (c *Controller) EnableBBRv2(config congestion.Config) error {
	return c.enableBBR(config, true)
}

// EnableCubic selects RFC 9438 before sending the first packet.
func (c *Controller) EnableCubic() error {
	if err := c.selectWindowController(); err != nil {
		return err
	}
	c.cubic = new(congestion.Cubic)
	return nil
}

// EnableReno selects the QUICHE-style Reno backoff. Explicit NewReno and
// the default retain the halving rule of RFC 9002 §7.3.2.
func (c *Controller) EnableReno() error {
	if err := c.selectWindowController(); err != nil {
		return err
	}
	c.reno = true
	return nil
}

func (c *Controller) selectWindowController() error {
	if c.bbr != nil || c.cubic != nil || c.reno || c.auto != nil {
		return errors.New("quic recovery: controller already selected")
	}
	for i := range c.spaces {
		if c.spaces[i].hasSent {
			return errors.New("quic recovery: controller selection after a send")
		}
	}
	return nil
}

func (c *Controller) enableBBR(config congestion.Config, v2 bool) error {
	if c.bbr != nil || c.cubic != nil || c.reno || c.auto != nil {
		return ErrBBRAlreadyEnabled
	}
	for i := range c.spaces {
		if c.spaces[i].hasSent || len(c.spaces[i].sentRanges) != 0 || len(c.spaces[i].sent) != 0 {
			return ErrBBRAlreadyStarted
		}
	}
	if config.MaxDatagramSize == 0 {
		config.MaxDatagramSize = c.Congestion.MSS
	}
	create := congestion.New
	if v2 {
		create = congestion.NewBBRv2
	}
	bbr, err := create(config)
	if err != nil {
		return err
	}
	c.bbr = bbr
	c.Congestion.MSS = config.MaxDatagramSize
	c.Congestion.Window = bbr.Cwnd()
	c.Congestion.BytesInFlight = bbr.BytesInFlight()
	c.Congestion.SlowStartThresh = int(^uint(0) >> 1)
	return nil
}

// BBREnabled reports whether a BBR model was selected.
func (c *Controller) BBREnabled() bool { return c.bbr != nil }

func New(maxDatagramSize int, maxAckDelay time.Duration) *Controller {
	if maxDatagramSize < 1200 {
		maxDatagramSize = 1200
	}
	if maxAckDelay < 0 {
		maxAckDelay = 0
	}
	maxCwnd := maxInt(14720, saturatingMulInt(maxDatagramSize, 2))
	initialWindow := minInt(saturatingMulInt(maxDatagramSize, 10), maxCwnd)
	c := &Controller{
		maxAckDelay: maxAckDelay,
		granularity: time.Millisecond,
		Congestion:  Congestion{MSS: maxDatagramSize, Window: initialWindow, SlowStartThresh: int(^uint(0) >> 1)},
		RTT:         RTTStats{Smoothed: 333 * time.Millisecond, Variance: 333 * time.Millisecond / 2, MaxAckDelay: maxAckDelay},
	}
	return c
}

func (c *Controller) state(space Space) *detector {
	if space > Application {
		return nil
	}
	return &c.spaces[space]
}

// OnPacketSent registers a packet after it has been handed to the socket.
func (c *Controller) OnPacketSent(space Space, p SentPacket) error {
	d := c.state(space)
	if d == nil {
		return ErrInvalidSentPacket
	}
	if p.Bytes < 0 || p.ECN > ECT0 {
		return ErrInvalidSentPacket
	}
	if p.Number > (1<<62)-1 {
		return ErrInvalidSentPacket
	}
	if p.AckEliciting && !p.InFlight {
		return ErrInvalidSentPacket
	}
	if d.hasSent && p.Number <= d.largestSent {
		return fmt.Errorf("%w: packet number %d is not greater than %d", ErrInvalidSentPacket, p.Number, d.largestSent)
	}
	p.AppLimited = c.appLimited
	if p.InFlight {
		if p.Bytes > int(^uint(0)>>1)-c.Congestion.BytesInFlight {
			return ErrInvalidSentPacket
		}
		if c.bbr != nil {
			if err := c.bbr.OnPacketSent(p.bbrPacket(space)); err != nil {
				return fmt.Errorf("%w: BBR send accounting: %v", ErrInvalidSentPacket, err)
			}
		}
		c.Congestion.BytesInFlight += p.Bytes
		c.syncBBR()
	}
	if n := len(d.sentRanges); n != 0 && d.sentRanges[n-1].Largest < (1<<62)-1 && d.sentRanges[n-1].Largest+1 == p.Number {
		d.sentRanges[n-1].Largest = p.Number
	} else {
		d.sentRanges = append(d.sentRanges, Range{Smallest: p.Number, Largest: p.Number})
	}
	if !d.hasSent || p.Number > d.largestSent {
		d.largestSent, d.hasSent = p.Number, true
	}
	if p.AckEliciting && p.InFlight {
		d.lastAckElicit = p.SentAt
	}
	if p.AckEliciting {
		c.updatePacer(p.SentAt, p.Bytes)
	}
	if p.ECN != NotECT && !c.ecnTrial.validated {
		c.ecnTrial.sent++
	}
	if !p.MTUProbe {
		c.track(&p)
	}
	switch p.ECN {
	case ECT0:
		d.sentECN.ECT0++
	case ECT1:
		d.sentECN.ECT1++
	}
	// ACK-only packets can still be the largest newly acknowledged
	// number in a range and provide its RTT sample (RFC 9002 §5.1).
	if p.InFlight {
		if len(d.sent) == cap(d.sent) {
			c.makeRoom(d)
		}
		d.sent = append(d.sent, p)
		// Prefer the last packet on equal timestamps. ACKs that consume
		// earlier members of that burst cannot change the PTO anchor.
		if p.AckEliciting && !p.SentAt.Before(d.latest) {
			d.latest, d.latestPN = p.SentAt, p.Number
		}
	} else {
		p.Frames = nil
		d.remember(p)
	}
	return nil
}

// OnAckReceived acknowledges every packet covered by ranges, updates RTT,
// removes acknowledged packets, and immediately detects packet/time-threshold
// losses. The returned packets are the frames the transport should retransmit.
func (c *Controller) OnAckReceived(space Space, ranges []Range, ackDelay time.Duration, now time.Time) (acked []SentPacket, lost []SentPacket, err error) {
	return c.AppendAcknowledged(nil, space, ranges, ackDelay, nil, now)
}

// ECNCounts contains the cumulative ECN counters carried by ACK_ECN.
type ECNCounts struct{ ECT0, ECT1, CE uint64 }

// OnAckReceivedWithECN is OnAckReceived with cumulative ACK_ECN feedback.
// ECN validation failures disable marking on this path.
// They do not turn an otherwise valid ACK into a connection error.
func (c *Controller) OnAckReceivedWithECN(space Space, ranges []Range, ackDelay time.Duration, ecn *ECNCounts, now time.Time) (acked []SentPacket, lost []SentPacket, err error) {
	return c.AppendAcknowledged(nil, space, ranges, ackDelay, ecn, now)
}

// AppendAcknowledged reuses caller-owned scratch for newly acknowledged packets.
func (c *Controller) AppendAcknowledged(scratch []SentPacket, space Space, ranges []Range, ackDelay time.Duration, ecn *ECNCounts, now time.Time) (acked []SentPacket, lost []SentPacket, err error) {
	return c.acknowledge(&scratch, false, space, ranges, ackDelay, ecn, now)
}

// TakeAcknowledged borrows a contiguous prefix of the send history when
// possible. The caller must clear the returned ACKs before sending again
// and must not retain the slice. Only discontiguous ACKs need scratch.
// The loss list is independent and keeps its ordinary ownership rules.
func (c *Controller) TakeAcknowledged(scratch *[]SentPacket, space Space, ranges []Range, ackDelay time.Duration, ecn *ECNCounts, now time.Time) (acked []SentPacket, lost []SentPacket, err error) {
	// An oversized result must have grown away from scratch before we
	// clear temporary references in the original backing array.
	if cap(*scratch) > MaxAckScratch {
		*scratch = nil
	}
	return c.acknowledge(scratch, true, space, ranges, ackDelay, ecn, now)
}

func (c *Controller) acknowledge(scratch *[]SentPacket, borrow bool, space Space, ranges []Range, ackDelay time.Duration, ecn *ECNCounts, now time.Time) (acked []SentPacket, lost []SentPacket, err error) {
	d := c.state(space)
	if d == nil || len(ranges) == 0 {
		return nil, nil, ErrInvalidAck
	}
	acked = (*scratch)[:0]
	valid := ranges
	ordered := true
	for i, r := range ranges {
		if r.Smallest > r.Largest || r.Largest > (1<<62)-1 {
			return nil, nil, ErrInvalidAck
		}
		if i > 0 && ranges[i-1].Largest < r.Largest {
			ordered = false
		}
	}
	if !ordered {
		valid = append([]Range(nil), ranges...)
		sort.Slice(valid, func(i, j int) bool { return valid[i].Largest > valid[j].Largest })
	}
	for i := 1; i < len(valid); i++ {
		// Distinct ACK ranges must have at least one unacknowledged packet
		// between them; adjacent ranges have a canonical single-range form.
		if valid[i-1].Smallest < 2 || valid[i].Largest > valid[i-1].Smallest-2 {
			return nil, nil, ErrInvalidAck
		}
	}
	largest := valid[0].Largest
	if !d.hasSent || largest > d.largestSent {
		return nil, nil, fmt.Errorf("%w: largest acknowledged %d, largest sent %d", ErrAckForUnsentPacket, largest, d.largestSent)
	}
	// Validated ACK ranges are in descending order. When the sender
	// skipped no numbers, containment of both extremes proves membership
	// for every intervening range, even across many receiver-side holes.
	if len(d.sentRanges) != 1 || valid[len(valid)-1].Smallest < d.sentRanges[0].Smallest || largest > d.sentRanges[0].Largest {
		for _, ackRange := range valid {
			i := sort.Search(len(d.sentRanges), func(i int) bool { return d.sentRanges[i].Largest >= ackRange.Largest })
			if i == len(d.sentRanges) || ackRange.Smallest < d.sentRanges[i].Smallest {
				return nil, nil, fmt.Errorf("%w: ACK range [%d,%d] includes an unsent packet", ErrAckForUnsentPacket, ackRange.Smallest, ackRange.Largest)
			}
		}
	}
	advances := !d.hasAcked || largest > d.largestAcked
	if advances {
		d.largestAcked, d.hasAcked = largest, true
	}
	flight := c.BytesInFlight()
	observe := c.auto != nil && c.autoEligible(space, flight, now)
	var largestSentAt time.Time
	var newlyMarked ECNCounts
	hasAckElicitingAck := false
	noteAck := func(p *SentPacket) {
		if p.Number == largest {
			largestSentAt = p.SentAt
		}
		switch p.ECN {
		case ECT0:
			newlyMarked.ECT0++
		case ECT1:
			newlyMarked.ECT1++
		}
		if p.AckEliciting {
			hasAckElicitingAck = true
		}
		c.noteDelivery(p.historyID)
	}
	if borrow && (len(d.sent) == 0 || d.sent[0].Number >= valid[0].Smallest) {
		// All older ACK ranges end before the first outstanding packet.
		acked = d.takePrefix(largest)
	} else {
		acked = d.removeAcknowledged(acked, valid)
		if borrow {
			if cap(acked) <= MaxAckScratch {
				*scratch = acked[:0]
			} else {
				// A later run may have outgrown a populated first run.
				clear((*scratch)[:cap(*scratch)])
			}
		}
	}
	for i := range acked {
		c.Congestion.BytesInFlight -= acked[i].Bytes
		noteAck(&acked[i])
	}
	// Lost and ACK-only packets have no outstanding flight or frames.
	// A late ACK for either can still break a persistent-loss interval.
	// ACK-only packets and losses can be recorded out of packet-number
	// order. The upper bound stays conservative across history eviction.
	// Skip old ranges outright and compact only after an actual match.
	if len(d.auxiliary) != 0 && d.auxMax >= valid[len(valid)-1].Smallest {
		kept, index := 0, len(valid)-1
		var high uint64
		for i := range d.auxiliary {
			p := &d.auxiliary[i]
			// A descending range cursor works for the common ordered run.
			// Search isolated older entries without rewinding the cursor.
			var covered bool
			if p.Number < high {
				covered = contains(valid, p.Number)
			} else {
				for index >= 0 && valid[index].Largest < p.Number {
					index--
				}
				covered = index >= 0 && valid[index].Smallest <= p.Number
				high = p.Number
			}
			if !covered {
				if i != kept {
					d.auxiliary[kept] = *p
				}
				kept++
				continue
			}
			if c.auto != nil && space == Application && p.auto {
				// A late ACK makes this loss ambiguous for auto selection.
				c.auto.reordered = true
			}
			noteAck(&SentPacket{Number: p.Number, SentAt: p.sentAt, ECN: p.ecn, AckEliciting: p.eliciting, historyID: p.historyID})
		}
		clear(d.auxiliary[kept:])
		if kept < len(d.auxiliary) {
			d.auxiliary = d.auxiliary[:kept]
			d.auxMax = 0
			for i := range d.auxiliary {
				d.auxMax = max(d.auxMax, d.auxiliary[i].Number)
			}
		}
	}
	if hasAckElicitingAck && (!c.isClient || c.peerAddressValidated || space == Handshake || c.handshakeConfirmed) {
		c.ptoCount = 0
	}
	if c.isClient && space == Handshake {
		c.peerAddressValidated = true
	}
	var sample time.Duration
	if hasAckElicitingAck && !largestSentAt.IsZero() && !now.Before(largestSentAt) {
		sample = now.Sub(largestSentAt)
		c.updateRTT(sample, ackDelay, space == Application)
	}
	if c.bbr != nil {
		for i := range acked {
			p := &acked[i]
			var rtt time.Duration
			if i == len(acked)-1 {
				rtt = sample
			}
			_ = c.bbr.OnPacketAcked(congestion.Ack{
				ID: bbrPacketID(space, p.Number), AckedAt: now, RTT: rtt,
			})
		}
		c.syncBBR()
	}
	if advances {
		c.processECN(d, ecn, newlyMarked, largestSentAt, now, flight)
	}
	// Retire an oversized history only after an ACK drains the flight.
	// A loss about to refill it must keep its storage. A borrowed prefix
	// remains valid through the caller's slice even after detaching here.
	if len(d.sent) == 0 && cap(d.storage) > maxIdleFlight && len(acked) != 0 && space == Application {
		// Keep a connection-private hint for the next burst, without a
		// strong reference from an idle connection. The slice header lives
		// separately so a collected hint can never revive a stale array.
		idle := d.storage[:0]
		c.idleFlight = weak.Make(&idle)
		d.sent, d.storage = nil, nil
	}
	lost = c.detectLost(space, d, now, flight)
	if len(acked) > 0 && c.bbr == nil {
		c.onCongestionAck(acked, now, flight)
	}
	if observe && len(acked) != 0 && !now.Before(c.auto.retryAt) {
		if p := acked[len(acked)-1]; p.Number != largest || !autoSample(p) {
			sample = 0
		}
		c.observeAuto(acked, now, sample, flight)
	}
	c.updatePacer(now, 0)
	return acked, lost, nil
}

// MaxAckScratch is the number of acknowledged packets that the transport
// can retain as empty scratch between calls.
const MaxAckScratch = 128

// The 256 -> 384 -> 576 growth step crosses the Go large-object
// threshold on 64-bit targets. Keep ordinary flights reusable.
const maxIdleFlight = 384

// The eligible packets are already in return order. Cap the view at the
// new head so even append on the borrowed prefix cannot touch a live packet.
func (d *detector) takePrefix(largest uint64) []SentPacket {
	if len(d.sent) == 0 || d.sent[0].Number > largest {
		return nil
	}
	// Numbers increase strictly. A contiguous run needs just one check.
	n := int(min(uint64(len(d.sent)), largest-d.sent[0].Number+1))
	if d.sent[n-1].Number > largest {
		n = sort.Search(n, func(i int) bool { return d.sent[i].Number > largest })
	}
	prefix := d.sent[:n:n]
	d.advance(n, prefix[n-1].Number)
	return prefix
}

// removeAcknowledged walks validated ACK ranges from oldest to newest.
// Copy whole runs of newly acknowledged packets into the caller's scratch.
func (d *detector) removeAcknowledged(acked []SentPacket, valid []Range) []SentPacket {
	// An ACK can only affect the prefix up to largest. Keep holes
	// immediately before the untouched suffix so a cumulative ACK never
	// copies the rest of a large flight.
	ri := len(valid) - 1
	if len(d.sent) > 0 && d.sent[0].Number >= valid[0].Smallest {
		ri = 0 // older ranges precede all outstanding packets
	}
	end := 0
	holes := d.sent[:0]
	for ; ri >= 0 && end < len(d.sent); ri-- {
		r := valid[ri]
		if d.sent[end].Number > r.Largest {
			continue
		}
		start := end
		for end < len(d.sent) && d.sent[end].Number < r.Smallest {
			end++
		}
		// Compact holes into already visited slots. consume slides them
		// immediately before the untouched suffix once the walk finishes.
		holes = append(holes, d.sent[start:end]...)
		first := end
		for end < len(d.sent) && d.sent[end].Number <= r.Largest {
			end++
		}
		need := len(acked) + (end - first)
		if need > cap(acked) && need <= MaxAckScratch {
			// Preserve geometric growth without rounding a reusable result
			// past the retention limit. Larger results use append below.
			size := max(need, min(MaxAckScratch, 2*cap(acked)))
			if cap(acked) == 0 {
				// Leave the usual four slots for small delayed ACKs,
				// without reserving more than this initial flight.
				size = max(size, min(4, len(d.sent)))
			}
			grown := make([]SentPacket, len(acked), size)
			copy(grown, acked)
			acked = grown
		}
		acked = append(acked, d.sent[first:end]...)
	}
	d.consume(end, holes)
	return acked
}

func contains(rs []Range, pn uint64) bool {
	if len(rs) == 1 {
		return rs[0].Smallest <= pn && pn <= rs[0].Largest
	}
	i := sort.Search(len(rs), func(i int) bool { return rs[i].Smallest <= pn })
	return i < len(rs) && pn <= rs[i].Largest
}

func (c *Controller) updateRTT(sample, ackDelay time.Duration, application bool) {
	c.RTT.Latest = sample
	if !c.RTT.Initialized {
		c.RTT.Min = sample
		c.RTT.Smoothed = sample
		c.RTT.Variance = sample / 2
		c.RTT.Initialized = true
		return
	}
	if sample < c.RTT.Min {
		c.RTT.Min = sample
	}
	adjusted := sample
	if application {
		if ackDelay < 0 {
			ackDelay = 0
		}
		if c.handshakeConfirmed && ackDelay > c.maxAckDelay {
			ackDelay = c.maxAckDelay
		}
		// Equivalent to sample >= min_rtt + ack_delay without risking
		// overflow in the addition.
		if sample >= c.RTT.Min && sample-c.RTT.Min >= ackDelay {
			adjusted -= ackDelay
		}
	}
	c.RTT.Smoothed = weightedDuration(c.RTT.Smoothed, 7, adjusted, 1, 8)
	delta := c.RTT.Smoothed - adjusted
	if delta < 0 {
		delta = -delta
	}
	c.RTT.Variance = weightedDuration(c.RTT.Variance, 3, delta, 1, 4)
}

func (c *Controller) lossDelay() time.Duration {
	base := c.RTT.Latest
	if c.RTT.Smoothed > base {
		base = c.RTT.Smoothed
	}
	if base == 0 {
		base = 333 * time.Millisecond
	}
	d := addDurationSaturated(base, base/8)
	if d < c.granularity {
		d = c.granularity
	}
	return d
}

func (c *Controller) detectLost(space Space, d *detector, now time.Time, flight int) []SentPacket {
	if !d.hasAcked {
		return nil
	}
	delay := c.lossDelay()
	var lost []SentPacket
	d.lossPending = false
	end := 0
	var holes [3]SentPacket
	kept := holes[:0]
	for end < len(d.sent) && d.sent[end].Number <= d.largestAcked {
		p := d.sent[end]
		end++
		if d.largestAcked-p.Number >= 3 || now.Sub(p.SentAt) >= delay {
			// Pack past a time-threshold hole without overwriting
			// unvisited packets. An ordered loss run needs no writes.
			if len(kept) != 0 {
				d.sent[end-1-len(kept)] = p
			}
		} else {
			kept = append(kept, p)
			if !d.lossPending || p.SentAt.Before(d.earliestLoss) {
				d.earliestLoss = p.SentAt
				d.lossPending = true
			}
		}
	}
	if n := end - len(kept); n > 0 {
		// Loss transfers ownership to the caller. Copy the packed prefix
		// once before consume clears it and restores the surviving holes.
		lost = make([]SentPacket, n)
		copy(lost, d.sent[:n])
		d.consume(end, kept)
		if c.auto != nil && c.autoEligible(space, flight, now) {
			c.auto.noteLoss(lost, now)
		}
		for _, p := range lost {
			c.Congestion.BytesInFlight -= p.Bytes
			if p.MTUProbe {
				if c.bbr != nil {
					_ = c.bbr.DiscardPacket(bbrPacketID(space, p.Number))
				}
				d.remember(p)
				continue
			}
			if p.ECN != NotECT && !c.ecnTrial.validated {
				c.ecnTrial.lost++
				if c.ecnTrial.lost == c.ecnTrial.sent {
					c.ecnDisabled = true
				}
			}
			d.remember(p)
			if c.bbr != nil {
				_ = c.bbr.OnPacketLost(bbrPacketID(space, p.Number), now)
			}
		}
		if c.bbr == nil {
			c.onCongestionLoss(lost, now, flight)
		}
		c.checkPersistentCongestion(lost, now)
		c.syncBBR()
	}
	return lost
}

func (c *Controller) onCongestionAck(acked []SentPacket, now time.Time, flight int) {
	// AppLimited marks the tail of a drained queue. A long-running sender
	// can still have data queued while falling far short of its window.
	// Use pre-ACK flight and exempt pacing delays (RFC 9002 §7.8).
	if flight < c.Congestion.Window/2 && c.PacingReady(now) {
		if c.cubic != nil {
			c.cubic.Pause()
		}
		return
	}
	var cubicAcked int
	for i := range acked {
		p := &acked[i]
		if p.MTUProbe || !p.InFlight || p.Bytes <= 0 || p.AppLimited || (!c.Congestion.recoveryStart.IsZero() && !p.SentAt.After(c.Congestion.recoveryStart)) {
			continue
		}
		if c.Congestion.Window < c.Congestion.SlowStartThresh {
			c.Congestion.Window = saturatingAddInt(c.Congestion.Window, p.Bytes)
		} else if c.cubic != nil {
			cubicAcked = saturatingAddInt(cubicAcked, p.Bytes)
		} else {
			// Spread the additive increase over the ACKs of a window. Carry
			// sub-byte credit so splitting the feedback cannot erase growth.
			// A single packet can contribute at most one MSS of increase.
			w, mss := uint64(c.Congestion.Window), uint64(c.Congestion.MSS)
			if w == 0 || mss == 0 {
				continue
			}
			if c.reno {
				// Match the number of full segments that can fit in the
				// window, but credit only the bytes actually acknowledged.
				w = max(mss, w/mss*mss)
			}
			hi, lo := bits.Mul64(mss, min(w, uint64(p.Bytes)))
			lo, carry := bits.Add64(lo, uint64(c.avoidanceRemainder), 0)
			inc, rem := bits.Div64(hi+carry, lo, w)
			c.avoidanceRemainder = int(rem)
			c.Congestion.Window = saturatingAddInt(c.Congestion.Window, int(inc))
		}
	}
	if cubicAcked > 0 {
		c.Congestion.Window = c.cubic.Increase(now, c.RTT.Smoothed, c.Congestion.Window, cubicAcked, c.Congestion.MSS)
	}
}

func (c *Controller) onCongestionLoss(lost []SentPacket, now time.Time, flight int) {
	var latestSent time.Time
	for _, p := range lost {
		if p.MTUProbe || !p.InFlight || p.Bytes <= 0 {
			continue
		}
		if p.SentAt.After(latestSent) {
			latestSent = p.SentAt
		}
	}
	if !latestSent.IsZero() {
		c.onCongestionEvent(latestSent, now, flight)
	}
}

func (c *Controller) onCongestionEvent(sentAt, now time.Time, flight int) {
	if !c.Congestion.recoveryStart.IsZero() && !sentAt.After(c.Congestion.recoveryStart) {
		return
	}
	mss := maxInt(c.Congestion.MSS, 1200)
	c.Congestion.recoveryStart = now
	c.Congestion.SlowStartThresh = maxInt(c.Congestion.Window/2, saturatingMulInt(2, mss))
	if c.reno {
		// Retain 70% using integer arithmetic without overflowing a large cwnd.
		w := c.Congestion.Window
		c.Congestion.SlowStartThresh = max(congestion.Backoff70(w), saturatingMulInt(2, mss))
	} else if c.cubic != nil {
		c.Congestion.SlowStartThresh = c.cubic.Reduce(c.Congestion.Window, flight, mss)
	}
	c.Congestion.Window = c.Congestion.SlowStartThresh
	c.avoidanceRemainder = 0
}

// LossTime returns the earliest time at which a packet can be declared lost.
func (c *Controller) LossTime(space Space) time.Time {
	d := c.state(space)
	if d == nil || !d.hasAcked {
		return time.Time{}
	}
	if !d.lossPending {
		return time.Time{}
	}
	return d.earliestLoss.Add(c.lossDelay())
}

// Keep a contiguous ACK prefix without retaining a second flight of
// headroom. Reclaim a consumed quarter before growing. A prefix
// slide copies at most three live entries per newly available slot.
func (c *Controller) makeRoom(d *detector) {
	n, capacity := len(d.sent), cap(d.storage)
	if capacity == 0 && d == &c.spaces[Application] && c.idleFlight != (weak.Pointer[[]SentPacket]{}) {
		idle := c.idleFlight.Value()
		c.idleFlight = weak.Pointer[[]SentPacket]{}
		if idle != nil {
			d.storage = *idle
			d.sent = d.storage[:0]
			return
		}
	}
	if capacity > 0 && n <= capacity*3/4 {
		copy(d.storage[:n], d.sent)
		// consume already cleared the dead prefix. Only duplicate live
		// records at the old tail can still pin retransmission data.
		clear(d.storage[max(n, capacity-n):capacity])
	} else {
		// Start with a few packets for handshake and sparse application
		// flights. Reach a full turn quickly once a burst outgrows it.
		size := n + n/2
		switch {
		case n == 0:
			size = 4
		case capacity < 256:
			size = max(16, 2*n)
		}
		d.storage = make([]SentPacket, 0, size)
		copy(d.storage[:n], d.sent)
	}
	d.sent = d.storage[:n]
}

func (d *detector) consume(n int, kept []SentPacket) {
	if n == len(kept) {
		return
	}
	last := d.sent[n-1].Number
	skip := n - len(kept)
	// kept can share the consumed prefix. Slide before clearing it.
	copy(d.sent[skip:n], kept)
	clear(d.sent[:skip])
	d.advance(skip, last)
}

func (d *detector) advance(skip int, last uint64) {
	d.sent = d.sent[skip:]
	if len(d.sent) == 0 {
		d.sent = d.storage[:0]
		d.latest = time.Time{}
		return
	}
	if d.latestPN <= last && !d.latest.IsZero() {
		d.latest = time.Time{}
		for _, p := range d.sent {
			if p.AckEliciting && !p.SentAt.Before(d.latest) {
				d.latest, d.latestPN = p.SentAt, p.Number
			}
		}
	}
}
func (d *detector) clearFlight() {
	d.sent, d.storage = nil, nil
	d.latest = time.Time{}
	d.lossPending = false
}

// LossAlarm chooses a single recovery deadline, with loss before PTO.
func (c *Controller) LossAlarm() (Space, time.Time) {
	var selected Space
	var deadline time.Time
	for _, loss := range []bool{true, false} {
		for i := range c.spaces {
			var t time.Time
			if loss {
				t = c.LossTime(Space(i))
			} else {
				t = c.PTODeadline(Space(i))
			}
			if !t.IsZero() && (deadline.IsZero() || t.Before(deadline)) {
				deadline, selected = t, Space(i)
			}
		}
		if !deadline.IsZero() {
			break
		}
	}
	return selected, deadline
}

// PTO returns the probe timeout for a space, including exponential backoff.
func (c *Controller) PTO(space Space, maxAckDelay time.Duration) time.Duration {
	return multiplyDurationSaturated(c.BasePTO(space, maxAckDelay), ptoBackoff(c.ptoCount))
}

// BasePTO returns the RTT-based probe timeout without exponential backoff.
// Idle deadlines must remain finite even if no further packets arrive.
func (c *Controller) BasePTO(space Space, maxAckDelay time.Duration) time.Duration {
	d := c.state(space)
	if d == nil {
		return 0
	}
	if space == Application && !c.handshakeConfirmed {
		return 0
	}
	variance := multiplyDurationSaturated(c.RTT.Variance, 4)
	if variance < c.granularity {
		variance = c.granularity
	}
	pto := addDurationSaturated(c.RTT.Smoothed, variance)
	if space == Application && c.handshakeConfirmed {
		if maxAckDelay < 0 {
			maxAckDelay = c.maxAckDelay
		}
		pto = addDurationSaturated(pto, maxAckDelay)
	}
	return pto
}

// PTODeadline returns the connection's current PTO deadline for a packet
// number space. It is based on the latest outstanding ack-eliciting packet.
func (c *Controller) PTODeadline(space Space) time.Time {
	d := c.state(space)
	if d == nil {
		return time.Time{}
	}
	last := d.latest
	if last.IsZero() {
		// A client must keep probing until the server has validated its
		// address, even after an ACK covering all Initial packets.
		if !c.isClient || c.peerAddressValidated || c.handshakeConfirmed || space == Application || d.lastAckElicit.IsZero() {
			return time.Time{}
		}
		for i := range c.spaces {
			if !c.spaces[i].latest.IsZero() {
				return time.Time{}
			}
		}
		if space == Initial && c.spaces[Handshake].hasSent {
			return time.Time{}
		}
		last = d.lastAckElicit
	}
	pto := c.PTO(space, c.maxAckDelay)
	if pto <= 0 {
		return time.Time{}
	}
	return last.Add(pto)
}

// OnLossDetectionTimeout runs loss detection and, if no packet is declared
// lost, reports whether a PTO probe is due. The caller sends a PING or probe
// packet when pto is true; loss frames are returned for retransmission.
func (c *Controller) OnLossDetectionTimeout(space Space, now time.Time) (lost []SentPacket, pto bool) {
	d := c.state(space)
	if d == nil {
		return nil, false
	}
	if lossAt := c.LossTime(space); !lossAt.IsZero() && !now.Before(lossAt) {
		lost = c.detectLost(space, d, now, c.BytesInFlight())
		if len(lost) != 0 {
			return lost, false
		}
	}
	// Loss-time alarms take precedence over PTO. Across packet number
	// spaces there is a single timer and a single backoff counter.
	if c.lastTimeout.Equal(now) {
		return nil, false
	}
	selected, deadline := c.LossAlarm()
	if !c.LossTime(selected).IsZero() {
		return nil, false
	}
	if selected == space && !deadline.IsZero() && !now.Before(deadline) {
		c.lastTimeout = now
		c.OnPTO(space)
		return nil, true
	}
	return nil, false
}

// SetHandshakeConfirmed enables max_ack_delay in application-data PTO calculation.
func (c *Controller) SetHandshakeConfirmed() { c.handshakeConfirmed = true }

// SetClientRole sets the endpoint role used by the RFC 9002 PTO reset rule.
func (c *Controller) SetClientRole(isClient bool) { c.isClient = isClient }

// SetPeerAddressValidated records completion of address validation. A client
// must retain PTO backoff on an Initial ACK until it knows the server validated
// its address.
func (c *Controller) SetPeerAddressValidated() { c.peerAddressValidated = true }

// SetAppLimited reports whether the sender is currently application- or
// flow-control-limited. Snapshot the decision at send time, since the
// application may already be writing again when an ACK arrives.
func (c *Controller) SetAppLimited(limited bool) {
	c.appLimited = limited
	if limited && c.cubic != nil {
		c.cubic.Pause()
	}
	if c.bbr != nil {
		c.bbr.SetAppLimited(limited)
	}
}

// PTOCount returns the connection-wide consecutive PTO count.
func (c *Controller) PTOCount() uint32 { return c.ptoCount }

// LastAckElicitingSentAt returns the timestamp used to arm a space's PTO.
func (c *Controller) LastAckElicitingSentAt(space Space) time.Time {
	if d := c.state(space); d != nil {
		return d.lastAckElicit
	}
	return time.Time{}
}

// OnPTO increments the shared backoff used by every packet number space.
func (c *Controller) OnPTO(space Space) {
	if c.state(space) != nil && c.ptoCount < 63 {
		c.ptoCount++
	}
}

// ProbePacket returns the oldest outstanding retransmittable packet, leaving
// the original in flight. A PTO alone is not evidence that a packet was lost.
func (c *Controller) ProbePacket(space Space) (SentPacket, bool) {
	d := c.state(space)
	if d == nil {
		return SentPacket{}, false
	}
	// Sent packet numbers are strictly increasing, including after
	// compaction. A single eligible packet decides the probe.
	for i := range d.sent {
		p := &d.sent[i]
		if p.Retransmittable && len(p.Frames) > 0 {
			return *p, true
		}
	}
	return SentPacket{}, false
}

// EndStreamRecovery detaches the application packet history after the
// endpoint has permanently stopped retransmitting STREAM data. Leave the
// final congestion and RTT measurements intact for diagnostics and close
// timing. Detached records can share payloads with probes or queued data.
func (c *Controller) EndStreamRecovery() {
	c.idleFlight = weak.Pointer[[]SentPacket]{}
	d := &c.spaces[Application]
	d.clearFlight()
	// Once the endpoint stops processing application ACKs, its late
	// feedback history no longer contributes delivery or RTT samples.
	d.auxiliary, d.auxMax = nil, 0
}

// RejectEarlyData releases the 0-RTT flight before replay at 1-RTT. Invoke
// on TLS rejection before sending a 1-RTT packet. Unlike discarding Initial
// keys, this preserves the Application packet number history.
func (c *Controller) RejectEarlyData() {
	c.idleFlight = weak.Pointer[[]SentPacket]{}
	d := c.state(Application)
	c.dropFlight(Application, d)
	d.lastAckElicit = time.Time{}
	d.auxiliary = nil
}

func (c *Controller) dropFlight(space Space, d *detector) {
	for _, p := range d.sent {
		c.Congestion.BytesInFlight -= p.Bytes
		if c.bbr != nil {
			_ = c.bbr.DiscardPacket(bbrPacketID(space, p.Number))
		}
	}
	d.clearFlight()
	c.syncBBR()
}

// DiscardPacketNumberSpace removes recovery state after Initial or Handshake
// keys are discarded. Application Data state cannot be discarded this way.
func (c *Controller) DiscardPacketNumberSpace(space Space) {
	if space == Application {
		return
	}
	d := c.state(space)
	if d == nil {
		return
	}
	c.dropFlight(space, d)
	*d = detector{}
	c.ptoCount = 0
}

// CanSend reports whether the selected congestion controller permits another
// packet of the given byte length.
func (c *Controller) CanSend(bytes int) bool {
	if c.bbr != nil {
		return c.bbr.CanSend(bytes)
	}
	if bytes < 0 || c.Congestion.BytesInFlight < 0 || c.Congestion.Window < c.Congestion.BytesInFlight {
		return false
	}
	return bytes <= c.Congestion.Window-c.Congestion.BytesInFlight
}

func (c *Controller) SendAllowance() int {
	if c.bbr != nil {
		return maxInt(0, c.bbr.Cwnd()-c.bbr.BytesInFlight())
	}
	return maxInt(0, c.Congestion.Window-c.Congestion.BytesInFlight)
}

func (c *Controller) BytesInFlight() int { return c.Congestion.BytesInFlight }

const windowPacingGain = 1.25

// PacingRate returns bytes per second. Window-based algorithms send at
// 1.25 cwnd per smoothed RTT (RFC 9002 §7.7).
func (c *Controller) PacingRate() float64 {
	if c.bbr == nil {
		// A loss timer's 1 ms granularity can span many RTTs on a fast
		// path. Using it as a floor can starve CUBIC of the flight needed
		// for window growth. Keep the fallback for zero-length samples.
		rtt := c.RTT.Smoothed
		if rtt <= 0 {
			rtt = time.Millisecond
		}
		return windowPacingGain * float64(c.Congestion.Window) / rtt.Seconds()
	}
	return c.bbr.PacingRate()
}

// PacingReady reports whether another ack-eliciting packet can be sent now.
func (c *Controller) PacingReady(now time.Time) bool {
	return c.nextPacingTime.IsZero() || !now.Before(c.nextPacingTime)
}

// TickCongestion advances time-based congestion-controller state. Call this
// from the connection timer so BBR can enter and leave ProbeRTT while idle.
func (c *Controller) TickCongestion(now time.Time) {
	if c.bbr == nil {
		return
	}
	c.bbr.Tick(now)
	c.syncBBR()
	c.updatePacer(now, 0)
}

// syncBBR mirrors BBR's accounting into the established recovery-facing
// congestion fields so callers have one source-independent snapshot.
func (c *Controller) syncBBR() {
	if c.bbr == nil {
		return
	}
	c.Congestion.Window = c.bbr.Cwnd()
	c.Congestion.BytesInFlight = c.bbr.BytesInFlight()
}

// The two low bits identify packet-number space; the remaining bits preserve
// the full QUIC packet-number range and avoid per-space ID collisions.
func bbrPacketID(space Space, number uint64) uint64 {
	return number<<2 | uint64(space)
}

func (p *SentPacket) bbrPacket(space Space) congestion.Packet {
	return congestion.Packet{
		ID: bbrPacketID(space, p.Number), Bytes: p.Bytes, SentAt: p.SentAt,
		AckEliciting: p.AckEliciting, InFlight: p.InFlight,
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func saturatingMulInt(a, b int) int {
	if a <= 0 || b <= 0 {
		return 0
	}
	max := int(^uint(0) >> 1)
	if a > max/b {
		return max
	}
	return a * b
}

func saturatingAddInt(a, b int) int {
	max := int(^uint(0) >> 1)
	min := -max - 1
	if b > 0 && a > max-b {
		return max
	}
	if b < 0 && a < min-b {
		return min
	}
	return a + b
}

func addDurationSaturated(a, b time.Duration) time.Duration {
	max := time.Duration(1<<63 - 1)
	min := time.Duration(-1 << 63)
	if b > 0 && a > max-b {
		return max
	}
	if b < 0 && a < min-b {
		return min
	}
	return a + b
}

func weightedDuration(a time.Duration, aw uint64, b time.Duration, bw, denominator uint64) time.Duration {
	if denominator == 0 {
		return 0
	}
	// The inputs are nonnegative RTT measurements. Splitting quotient and
	// remainder avoids overflowing the intermediate weighted sum.
	qa, qb := uint64(a)/denominator, uint64(b)/denominator
	ra, rb := uint64(a)%denominator, uint64(b)%denominator
	whole := qa*aw + qb*bw
	frac := (ra*aw + rb*bw) / denominator
	max := uint64(1<<63 - 1)
	if whole > max || frac > max-whole {
		return time.Duration(max)
	}
	return time.Duration(whole + frac)
}

func ptoBackoff(count uint32) uint64 {
	if count >= 63 {
		return uint64(1) << 63
	}
	return uint64(1) << count
}

func multiplyDurationSaturated(d time.Duration, factor uint64) time.Duration {
	if d <= 0 {
		return 0
	}
	if factor == 0 {
		return 0
	}
	if uint64(d) > uint64(^uint64(0)>>1)/factor {
		return time.Duration(^uint64(0) >> 1)
	}
	return d * time.Duration(factor)
}

// RewriteFrames updates retransmission obligations without altering wire
// byte counts, delivery samples or congestion state. Returning nil removes
// a superseded frame, e.g. bytes beyond a reliable stream reset prefix.
func (c *Controller) RewriteFrames(space Space, edit func(any) any) {
	d := c.state(space)
	if d == nil {
		return
	}
	for pn, p := range d.sent {
		if !p.Retransmittable {
			continue
		}
		kept := p.Frames[:0]
		for _, f := range p.Frames {
			if v := edit(f); v != nil {
				kept = append(kept, v)
			}
		}
		clear(p.Frames[len(kept):])
		if len(kept) == 0 {
			// The slice can point inside a STREAM carrier. Even an empty
			// slice would keep its former data alive until ACK or loss.
			kept = nil
		}
		p.Frames, p.Retransmittable = kept, len(kept) > 0
		d.sent[pn] = p
	}
}

func (c *Controller) CongestionDeadline() time.Time {
	if c.bbr != nil {
		return c.bbr.NextDeadline()
	}
	return time.Time{}
}
