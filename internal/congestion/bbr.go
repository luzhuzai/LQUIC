// Package congestion implements BBRv1, BBRv2, and CUBIC congestion control.
//
// It is intentionally independent of packet encoding and loss recovery. The
// caller reports packets handed to the network, ACKs, and losses; this package
// maintains bytes in flight, delivery-rate samples, pacing, and congestion
// window state. A Controller is not safe for concurrent use; serialize calls
// with the connection's packet/recovery event loop.
//
// BBR controllers share the Startup, Drain, ProbeBW, and ProbeRTT states.
// Callers schedule packets using
// PacingRate and Cwnd, and call Tick periodically (or on packet events) so
// ProbeRTT and min-RTT expiry progress.
package congestion

import (
	"errors"
	"math"
	"time"
)

var (
	ErrInvalidConfig   = errors.New("bbr: invalid configuration")
	ErrInvalidPacket   = errors.New("bbr: invalid packet")
	ErrDuplicatePacket = errors.New("bbr: duplicate outstanding packet ID")
	ErrUnknownPacket   = errors.New("bbr: packet ID is not outstanding")
)

// State is the current BBRv1 operating mode.
type State uint8

const (
	Startup State = iota
	Drain
	ProbeBW
	ProbeRTT
)

func (s State) String() string {
	switch s {
	case Startup:
		return "Startup"
	case Drain:
		return "Drain"
	case ProbeBW:
		return "ProbeBW"
	case ProbeRTT:
		return "ProbeRTT"
	default:
		return "Unknown"
	}
}

// Config controls implementation and path-specific initial values. Zero
// values select the BBRv1 defaults. MaxDatagramSize must be at least one byte.
type Config struct {
	MaxDatagramSize         int
	InitialCongestionWindow int
	MinRTTWindow            time.Duration
	ProbeRTTDuration        time.Duration
}

// Packet describes a sent QUIC packet. ID must be unique among all outstanding
// packets across packet-number spaces. Bytes is its wire size. InFlight should
// match the transport's RFC 9002 bytes-in-flight accounting.
type Packet struct {
	ID           uint64
	Bytes        int
	SentAt       time.Time
	AckEliciting bool
	InFlight     bool
}

// Ack is a packet delivery event. RTT is a newly measured RTT sample (zero if
// this ACK does not provide one). AppLimited records whether the application
// was unable to provide enough data to fill the path when the sample formed.
type Ack struct {
	ID         uint64
	AckedAt    time.Time
	RTT        time.Duration
	AppLimited bool
}

type sentPacket struct {
	Packet
	deliveredAtSend uint64
	deliveredTime   time.Time
	firstSentTime   time.Time
	txInFlight      int
	probe           bool // BBRv2 ProbeBW up phase
	probeRTT        bool // BBRv1 packet sent under the four-datagram cap
	appLimited      bool
}

type rateSample struct {
	bytes      uint64
	duration   time.Duration
	appLimited bool
	valid      bool
}

type bandwidthSample struct {
	rate  float64 // bytes per second
	round uint64
}

// Controller exposes the congestion state needed by the packet scheduler.
// Values are byte counts and PacingRate is bytes per second.
type Controller struct {
	cfg                       Config
	v2                        *bbr2Model
	lastHigh, lastCE, ceUntil time.Time
	ceRate                    float64
	probeRTTSample            time.Duration
	priorCwnd                 int
	aggregation               ackAggregation

	state     State
	modeSince time.Time

	maxBandwidth         float64
	bandwidthFilter      []bandwidthSample
	roundCount           uint64
	bandwidthRound       uint64 // BBRv1 filter age, excluding ProbeRTT rounds
	roundEndDelivered    uint64
	hasRound             bool
	fullBandwidth        float64
	fullBandwidthRounds  uint8
	fullBandwidthReached bool

	minRTT         time.Duration
	minRTTAt       time.Time
	rttInitialized bool

	bytesInFlight int
	delivered     uint64
	deliveredTime time.Time
	firstSentTime time.Time
	packets       map[uint64]sentPacket

	pacingRate      float64
	cwnd            int
	appLimited      bool
	appLimitedUntil uint64

	probeBWPhase      uint8
	probeBWLoss       bool
	probeBWStart      time.Time
	probeRTTStarted   time.Time
	probeRTTDone      time.Time
	probeRTTRound     uint64
	probeRTTExpired   bool
	probeRTTExitState State
	lastNow           time.Time
	pathGeneration    uint64
}

const (
	startupPacingGain         = 2.885
	startupCwndGain           = 2.0
	drainPacingGain           = 1.0 / startupPacingGain
	probeBWBaseGain           = 1.0
	probeRTTCwndGain          = 0.5
	fullBandwidthGrowth       = 1.25
	fullBandwidthRoundsToExit = 3
	bandwidthFilterRounds     = 10
	probeBWCycleLength        = 8
)

// New creates a controller. The default initial cwnd is 10 datagrams, clamped
// to at least 2 datagrams. The BBR model starts in Startup with the RFC-style
// initial RTT estimate of 333ms until a real sample arrives.
func New(config Config) (*Controller, error) {
	if config.MaxDatagramSize == 0 {
		config.MaxDatagramSize = 1200
	}
	if config.MaxDatagramSize < 1 {
		return nil, ErrInvalidConfig
	}
	if config.MaxDatagramSize > int(^uint(0)>>1)/4 {
		return nil, ErrInvalidConfig
	}
	if config.MinRTTWindow == 0 {
		config.MinRTTWindow = 10 * time.Second
	}
	if config.ProbeRTTDuration == 0 {
		config.ProbeRTTDuration = 200 * time.Millisecond
	}
	if config.MinRTTWindow < 0 || config.ProbeRTTDuration < 0 {
		return nil, ErrInvalidConfig
	}
	initialCwnd := config.InitialCongestionWindow
	if initialCwnd == 0 {
		if config.MaxDatagramSize > int(^uint(0)>>1)/10 {
			return nil, ErrInvalidConfig
		}
		initialCwnd = min(config.MaxDatagramSize*10, max(14720, config.MaxDatagramSize*2))
		if initialCwnd < config.MaxDatagramSize*2 {
			initialCwnd = config.MaxDatagramSize * 2
		}
	}
	if initialCwnd < config.MaxDatagramSize*2 {
		initialCwnd = config.MaxDatagramSize * 2
	}
	config.InitialCongestionWindow = initialCwnd
	c := &Controller{
		cfg:        config,
		state:      Startup,
		minRTT:     333 * time.Millisecond,
		cwnd:       initialCwnd,
		pacingRate: float64(initialCwnd) / (333 * time.Millisecond).Seconds() * startupPacingGain,
		packets:    make(map[uint64]sentPacket),
	}
	return c, nil
}

// NewFromWindow starts BBRv1 at the previous sender's window and pacing
// rate. The caller imports outstanding packets before accepting new sends.
func NewFromWindow(config Config, now time.Time, minRTT time.Duration, pacingRate float64) (*Controller, error) {
	if now.IsZero() || minRTT <= 0 || pacingRate <= 0 {
		return nil, ErrInvalidConfig
	}
	c, err := New(config)
	if err != nil {
		return nil, err
	}
	c.updateRTT(minRTT, now)
	c.pacingRate = pacingRate
	return c, nil
}

// IsBBRv2 distinguishes the two models in transport statistics.
func (c *Controller) IsBBRv2() bool { return c.v2 != nil }

func (c *Controller) accountPacket(packet Packet) error {
	if packet.Bytes < 0 || packet.SentAt.IsZero() || (packet.AckEliciting && !packet.InFlight) {
		return ErrInvalidPacket
	}
	if _, ok := c.packets[packet.ID]; ok {
		return ErrDuplicatePacket
	}
	c.observeTime(packet.SentAt)
	if packet.InFlight {
		if packet.Bytes > math.MaxInt-c.bytesInFlight {
			return ErrInvalidPacket
		}
		c.bytesInFlight += packet.Bytes
	}
	return nil
}

// AdoptPacket charges an existing flight without fabricating a delivery
// snapshot. A zero deliveredTime marks packets sent before sampling began.
func (c *Controller) AdoptPacket(packet Packet) error {
	if err := c.accountPacket(packet); err != nil {
		return err
	}
	c.packets[packet.ID] = sentPacket{Packet: packet}
	return nil
}

// OnPacketSent records a packet accepted by the socket and captures the
// delivery snapshot used when its ACK later produces a rate sample.
func (c *Controller) OnPacketSent(packet Packet) error {
	if err := c.accountPacket(packet); err != nil {
		return err
	}
	if c.firstSentTime.IsZero() || c.bytesInFlight == packet.Bytes {
		c.deliveredTime = packet.SentAt
		c.firstSentTime = packet.SentAt
	}
	if c.deliveredTime.IsZero() {
		c.deliveredTime = packet.SentAt
	}
	c.packets[packet.ID] = sentPacket{
		Packet:          packet,
		deliveredAtSend: c.delivered,
		deliveredTime:   c.deliveredTime,
		firstSentTime:   c.firstSentTime,
		txInFlight:      c.bytesInFlight,
		probe:           c.v2 != nil && c.state == ProbeBW && c.v2.phase == probeUp,
		probeRTT:        c.v2 == nil && c.state == ProbeRTT,
		appLimited:      c.appLimited || c.delivered < c.appLimitedUntil,
	}
	return nil
}

// OnPacketAcked accounts delivery and updates the BBR bandwidth and RTT
// models. RTT may be zero when the caller has no eligible RTT sample.
func (c *Controller) OnPacketAcked(ack Ack) error {
	p, ok := c.packets[ack.ID]
	if !ok {
		return ErrUnknownPacket
	}
	if ack.AckedAt.IsZero() || ack.RTT < 0 {
		return ErrInvalidPacket
	}
	c.observeTime(ack.AckedAt)
	priorFlight := c.bytesInFlight
	delete(c.packets, ack.ID)
	if p.InFlight {
		c.bytesInFlight -= p.Bytes
		if c.bytesInFlight < 0 {
			c.bytesInFlight = 0
		}
	}
	if p.deliveredTime.IsZero() {
		return nil
	}
	newlyDelivered := uint64(0)
	if p.InFlight {
		newlyDelivered = uint64(p.Bytes)
		c.delivered = saturatingAdd(c.delivered, newlyDelivered)
		c.deliveredTime = ack.AckedAt
		c.firstSentTime = p.SentAt
	}
	sample := rateSample{}
	if p.InFlight {
		sample = c.makeRateSample(p, ack)
	}
	if ack.RTT > 0 {
		c.updateRTT(ack.RTT, ack.AckedAt)
	}
	if p.InFlight {
		c.maybeAdvanceRound(p, sample.appLimited)
		if sample.valid && !p.probeRTT && (c.v2 != nil || c.state != ProbeRTT) {
			c.updateBandwidth(sample, ack.AckedAt)
		}
		if c.v2 != nil {
			c.v2.onDelivery(c, p, sample)
		}
	}
	c.updateModel(ack.AckedAt, priorFlight, false)
	c.updateCwnd(newlyDelivered, sample, ack.AckedAt)
	c.updatePacingRate()
	return nil
}

// OnPacketLost removes a packet from bytes in flight. BBRv1 does not halve the
// congestion window on each loss; Startup exits on lack of bandwidth growth
// and the ProbeBW model continues to use its bandwidth estimate.
func (c *Controller) OnPacketLost(id uint64, now time.Time) error {
	p, ok := c.packets[id]
	if !ok {
		return ErrUnknownPacket
	}
	if now.IsZero() {
		return ErrInvalidPacket
	}
	c.observeTime(now)
	priorFlight := c.bytesInFlight
	delete(c.packets, id)
	if p.InFlight {
		c.bytesInFlight -= p.Bytes
		if c.bytesInFlight < 0 {
			c.bytesInFlight = 0
		}
	}
	if c.v2 != nil && p.InFlight {
		c.v2.onLoss(c, p, now)
	}
	if p.InFlight {
		if c.state == ProbeBW && (c.aggregation.peak > 0 || c.aggregation.previous > 0) {
			c.cwnd = min(c.cwnd, c.baseWindow())
		}
		c.aggregation = ackAggregation{}
	}
	c.updateModel(now, priorFlight, p.InFlight)
	c.updatePacingRate()
	return nil
}

// SetAppLimited marks whether the application currently has insufficient data
// to keep the path busy. When transitioning to app-limited, the current flight
// is included in the threshold so old in-flight ACKs remain eligible samples.
func (c *Controller) SetAppLimited(limited bool) {
	if limited && !c.appLimited {
		flight := uint64(maxInt(c.bytesInFlight, 0))
		c.appLimitedUntil = saturatingAdd(c.delivered, flight)
	}
	c.appLimited = limited
}

// Tick advances time-based BBR transitions. Invoke it from the recovery timer
// even when no packet arrives, especially to complete ProbeRTT.
func (c *Controller) Tick(now time.Time) {
	if now.IsZero() {
		return
	}
	c.observeTime(now)
	c.updateModel(now, c.bytesInFlight, false)
	c.updatePacingRate()
}

// ResetPath clears measurements and outstanding packet accounting for a new
// network path while retaining the configured datagram size and initial cwnd.
func (c *Controller) ResetPath(now time.Time) {
	fresh, _ := New(c.cfg)
	if c.v2 != nil {
		fresh.v2 = new(bbr2Model)
	}
	fresh.pathGeneration = c.pathGeneration + 1
	fresh.modeSince, fresh.lastNow = now, now
	*c = *fresh
}

// State returns the current BBRv1 mode.
func (c *Controller) State() State { return c.state }

// Cwnd is the current congestion window in bytes.
func (c *Controller) Cwnd() int { return c.cwnd }

// OnPersistentCongestion applies QUIC's RFC 9002 minimum congestion window.
// Re-probe the path without losing outstanding packet accounting.
func (c *Controller) OnPersistentCongestion() {
	if c == nil {
		return
	}
	mss := c.cfg.MaxDatagramSize
	if mss < 1200 {
		mss = 1200
	}
	c.cwnd = 2 * mss
	c.fullBandwidthReached = false
	c.fullBandwidthRounds = 0
	c.fullBandwidth = 0
	c.state = Startup
	c.maxBandwidth, c.bandwidthFilter = 0, nil
	c.aggregation = ackAggregation{}
	c.minRTTAt, c.rttInitialized = time.Time{}, false
	c.probeRTTExpired = false
	c.pacingRate = float64(c.cwnd) / c.minRTT.Seconds() * startupPacingGain
	if c.v2 != nil {
		*c.v2 = bbr2Model{}
	}
}

// BytesInFlight is the controller's accounted in-flight wire data.
func (c *Controller) BytesInFlight() int { return c.bytesInFlight }

// PacingRate is the target send rate in bytes per second. Before the first
// delivery-rate sample, it uses the initial congestion window and RTT estimate.
func (c *Controller) PacingRate() float64 { return c.pacingRate }

// Bandwidth is the max-filtered delivery rate in bytes per second.
func (c *Controller) Bandwidth() float64 { return c.modelRate() }

// MinRTT returns the current min-RTT estimate and its sample time.
func (c *Controller) MinRTT() (time.Duration, time.Time) { return c.minRTT, c.minRTTAt }

// PathGeneration increments each time ResetPath is called.
func (c *Controller) PathGeneration() uint64 { return c.pathGeneration }

// CanSend reports whether adding bytes would exceed cwnd. Pacing is a separate
// time constraint and is exposed through PacingRate.
func (c *Controller) CanSend(bytes int) bool {
	return bytes >= 0 && bytes <= c.cwnd && c.bytesInFlight <= c.cwnd-bytes
}

func (c *Controller) makeRateSample(p sentPacket, ack Ack) rateSample {
	if p.Bytes <= 0 || ack.AckedAt.Before(p.SentAt) {
		return rateSample{}
	}
	delivered := c.delivered - p.deliveredAtSend
	sendElapsed := p.SentAt.Sub(p.firstSentTime)
	ackElapsed := ack.AckedAt.Sub(p.deliveredTime)
	duration := maxDuration(sendElapsed, ackElapsed)
	if duration <= 0 {
		return rateSample{}
	}
	appLimited := ack.AppLimited || p.appLimited
	return rateSample{bytes: delivered, duration: duration, appLimited: appLimited, valid: delivered > 0}
}

func (c *Controller) updateBandwidth(sample rateSample, _ time.Time) {
	rate := float64(sample.bytes) / sample.duration.Seconds()
	if rate <= 0 || math.IsInf(rate, 0) || math.IsNaN(rate) {
		return
	}
	if sample.appLimited && rate <= c.maxBandwidth {
		return
	}
	if c.v2 != nil {
		c.v2.bwHi[1] = max(c.v2.bwHi[1], rate)
		c.maxBandwidth = max(c.v2.bwHi[0], c.v2.bwHi[1])
		return
	}
	// A per-round maximum bounds this filter even on a very fast path.
	n := len(c.bandwidthFilter)
	if n > 0 && c.bandwidthFilter[n-1].round == c.bandwidthRound {
		c.bandwidthFilter[n-1].rate = max(c.bandwidthFilter[n-1].rate, rate)
	} else {
		// An application-limited ACK is not evidence of a lower path
		// rate. Age the filter only when a replacement sample qualifies.
		c.expireBandwidthFilter()
		c.bandwidthFilter = append(c.bandwidthFilter, bandwidthSample{rate: rate, round: c.bandwidthRound})
	}
	c.maxBandwidth = max(c.maxBandwidth, rate)
}

func (c *Controller) maybeAdvanceRound(p sentPacket, limited bool) {
	// A delivery round advances when the acknowledged packet was sent after
	// the delivery snapshot that ended the previous round. Packet IDs remain
	// opaque and need not be shared across QUIC packet-number spaces.
	if !c.hasRound || p.deliveredAtSend >= c.roundEndDelivered {
		c.roundCount++
		c.roundEndDelivered = c.delivered
		c.hasRound = true
		if c.state != ProbeRTT && !p.probeRTT {
			c.aggregation.nextRound()
		}
		if c.v2 != nil {
			c.v2.round(c)
		} else if c.state != ProbeRTT && !p.probeRTT {
			// A short path can complete dozens of rounds under the four-packet
			// cap. Advance the probe timer, but don't age out the path estimate
			// on those rounds, including their ACKs after leaving ProbeRTT.
			c.bandwidthRound++
		}
		if !limited && c.state == Startup && c.maxBandwidth > 0 {
			if c.fullBandwidth == 0 || c.maxBandwidth >= c.fullBandwidth*fullBandwidthGrowth {
				c.fullBandwidth = c.maxBandwidth
				c.fullBandwidthRounds = 0
			} else {
				c.fullBandwidthRounds++
				if c.fullBandwidthRounds >= fullBandwidthRoundsToExit {
					c.fullBandwidthReached = true
				}
			}
		}
	}
}

func (c *Controller) expireBandwidthFilter() {
	cutoff := uint64(0)
	if c.bandwidthRound > bandwidthFilterRounds {
		cutoff = c.bandwidthRound - bandwidthFilterRounds + 1
	}
	kept := c.bandwidthFilter[:0]
	maxRate := float64(0)
	for _, entry := range c.bandwidthFilter {
		if entry.round >= cutoff {
			kept = append(kept, entry)
			if entry.rate > maxRate {
				maxRate = entry.rate
			}
		}
	}
	c.bandwidthFilter = kept
	c.maxBandwidth = maxRate
}

func (c *Controller) updateRTT(sample time.Duration, now time.Time) {
	if c.state == ProbeRTT && (c.probeRTTSample == 0 || sample < c.probeRTTSample) {
		c.probeRTTSample = sample
	}
	if !c.rttInitialized || sample < c.minRTT {
		c.minRTT = sample
		c.minRTTAt = now
		c.rttInitialized = true
		if c.state == ProbeRTT {
			c.probeRTTExpired = false
		}
	}
}

func (c *Controller) updateModel(now time.Time, priorFlight int, lost bool) {
	if c.state != ProbeRTT && c.rttInitialized && now.Sub(c.minRTTAt) >= c.cfg.MinRTTWindow {
		c.probeRTTExpired = true
	}
	switch c.state {
	case Startup:
		if c.fullBandwidthReached {
			c.enter(Drain, now)
		}
	case Drain:
		if c.bytesInFlight <= c.targetCwnd(1) {
			c.enter(ProbeBW, now)
		}
	case ProbeBW:
		if c.probeRTTExpired {
			c.probeRTTExitState = ProbeBW
			c.enter(ProbeRTT, now)
		} else if c.v2 != nil {
			c.v2.advance(c, now)
		} else {
			c.advanceProbeBW(now, priorFlight, lost)
		}
	}
	if c.state == ProbeRTT {
		if c.bytesInFlight <= c.probeRTTWindow() {
			if c.probeRTTStarted.IsZero() {
				c.probeRTTStarted = now
				c.probeRTTDone = now.Add(c.cfg.ProbeRTTDuration)
				c.probeRTTRound = c.roundCount
			}
			if !now.Before(c.probeRTTDone) && c.roundCount > c.probeRTTRound {
				if c.probeRTTSample > 0 {
					c.minRTT = c.probeRTTSample
				}
				c.cwnd = c.boundedWindow(max(c.cwnd, c.priorCwnd))
				c.minRTTAt = now
				c.probeRTTExpired = false
				c.probeRTTStarted, c.probeRTTDone = time.Time{}, time.Time{}
				next := c.probeRTTExitState
				if next != ProbeBW {
					next = ProbeBW
				}
				c.enter(next, now)
			}
		} else {
			c.probeRTTStarted, c.probeRTTDone = time.Time{}, time.Time{}
		}
	}
}

// Advance a single gain phase per observation. On short paths a delayed
// wakeup may span several RTTs without actually probing any extra bandwidth.
func (c *Controller) advanceProbeBW(now time.Time, priorFlight int, lost bool) {
	elapsed := now.Sub(c.probeBWStart) >= c.minRTT
	switch c.probeBWPhase {
	case 0:
		c.probeBWLoss = c.probeBWLoss || lost
		if !elapsed || (!c.probeBWLoss && priorFlight < c.targetCwnd(1.25)) {
			return
		}
	case 1:
		if !elapsed && c.bytesInFlight > c.targetCwnd(1) {
			return
		}
	default:
		if !elapsed {
			return
		}
	}
	c.probeBWPhase = (c.probeBWPhase + 1) % probeBWCycleLength
	c.probeBWLoss = false
	c.probeBWStart = now
}

func (c *Controller) probeRTTWindow() int {
	limit := c.cfg.MaxDatagramSize * 4
	if c.v2 != nil {
		limit = max(limit, c.targetCwnd(probeRTTCwndGain))
	}
	return limit
}

func (c *Controller) baseWindow() int {
	return max(c.targetCwnd(c.cwndGain()), c.cfg.MaxDatagramSize*4)
}

func (c *Controller) updateCwnd(newlyAcked uint64, sample rateSample, now time.Time) {
	target := c.baseWindow()
	if c.state == ProbeBW && c.fullBandwidthReached && c.maxBandwidth > 0 && !now.Before(c.ceUntil) {
		extra := c.aggregation.update(now, int(newlyAcked), sample, c)
		target += min(math.MaxInt-target, extra)
	}
	inc := min(math.MaxInt-c.cwnd, int(newlyAcked))
	if c.fullBandwidthReached {
		c.cwnd = min(c.cwnd+inc, target)
	} else if !sample.appLimited && (c.cwnd < target || c.delivered < uint64(c.cfg.InitialCongestionWindow)) {
		c.cwnd += inc
	}
	if c.state == ProbeRTT {
		c.cwnd = min(c.cwnd, c.probeRTTWindow())
	}
	c.cwnd = c.boundedWindow(c.cwnd)
}

func (c *Controller) updatePacingRate() {
	if c.maxBandwidth <= 0 {
		return
	}
	rate := c.modelRate() * c.pacingGain()
	if !c.fullBandwidthReached && rate < float64(c.cwnd)/c.minRTT.Seconds() {
		rate = float64(c.cwnd) / c.minRTT.Seconds()
	}
	if c.lastNow.Before(c.ceUntil) {
		rate = min(rate, c.ceRate)
	}
	if rate > 0 && !math.IsInf(rate, 0) && !math.IsNaN(rate) {
		c.pacingRate = rate
	}
}

func (c *Controller) targetCwnd(gain float64) int {
	if c.maxBandwidth <= 0 || c.minRTT <= 0 {
		return c.cwnd
	}
	target := c.modelRate() * c.minRTT.Seconds() * gain
	if target >= float64(math.MaxInt) {
		return math.MaxInt
	}
	return int(target)
}

func (c *Controller) pacingGain() float64 {
	switch c.state {
	case Startup:
		return startupPacingGain
	case Drain:
		return drainPacingGain
	case ProbeRTT:
		return 1
	case ProbeBW:
		if c.v2 != nil {
			switch c.v2.phase {
			case probeDown:
				return 0.75
			case probeUp:
				return 1.25
			default:
				return 1
			}
		}
		switch c.probeBWPhase {
		case 0:
			return 1.25
		case 1:
			return 0.75
		default:
			return probeBWBaseGain
		}
	default:
		return 1
	}
}

func (c *Controller) cwndGain() float64 {
	if c.state == Startup || c.state == Drain {
		return startupCwndGain
	}
	if c.state == ProbeRTT {
		return probeRTTCwndGain
	}
	return 2
}

func (c *Controller) enter(state State, now time.Time) {
	if c.state == state {
		return
	}
	c.state = state
	c.modeSince = now
	switch state {
	case ProbeBW:
		if c.v2 != nil {
			c.v2.enter(c, probeDown, now)
		}
		c.probeBWPhase = 0
		c.probeBWLoss = false
		c.probeBWStart = now
	case ProbeRTT:
		c.priorCwnd, c.probeRTTSample = c.cwnd, 0
		c.cwnd = min(c.cwnd, c.probeRTTWindow())
		c.probeRTTStarted, c.probeRTTDone = time.Time{}, time.Time{}
	}
	c.updatePacingRate()
}

func (c *Controller) observeTime(now time.Time) {
	if c.lastNow.IsZero() || now.After(c.lastNow) {
		c.lastNow = now
	}
}

func maxDuration(a, b time.Duration) time.Duration {
	if a > b {
		return a
	}
	return b
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func saturatingAdd(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

// NextDeadline is the next model transition that can progress without an ACK.
func (c *Controller) NextDeadline() time.Time {
	if c.state == ProbeRTT {
		if c.bytesInFlight <= c.probeRTTWindow() && c.roundCount > c.probeRTTRound {
			return c.probeRTTDone
		}
	} else if c.rttInitialized && !c.probeRTTExpired {
		return c.minRTTAt.Add(c.cfg.MinRTTWindow)
	}
	return time.Time{}
}
