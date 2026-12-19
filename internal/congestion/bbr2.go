package congestion

import (
	"math"
	"math/rand/v2"
	"time"
)

// bbr2Model contains the path bounds and four-phase bandwidth probe of
// Google's BBRv2 design. This QUIC implementation uses cumulative, validated
// ACK_ECN feedback, not TCP ECE transitions. Rates are bytes/s.
type bbr2Model struct {
	phase         probePhase
	phaseRound    uint64
	probeAt       time.Time
	probeRound    uint64
	probeUpAcked  int
	probeUpRounds int

	bwLo, bwLatest                         float64
	inflightLo, inflightHi, inflightLatest int
	bwHi                                   [2]float64
	lossBytes, lossFlight                  int
	lossEvents                             int
	lastLoss                               time.Time
	ecnAlpha                               float64
	ce, marked                             uint64
	highECNRounds                          int
}

type probePhase uint8

const (
	probeDown probePhase = iota
	probeCruise
	probeRefill
	probeUp
)

const (
	lossThreshold = 0.02
	beta          = 0.3
	headroom      = 0.15
)

// NewBBRv2 shares BBRv1's delivery sampler and RTT estimator. BBRv2 uses
// separate ProbeBW phases, bandwidth filters and congestion bounds.
func NewBBRv2(config Config) (*Controller, error) {
	c, err := New(config)
	if err != nil {
		return nil, err
	}
	c.v2 = new(bbr2Model)
	return c, nil
}

// DiscardPacket releases flight without reporting a congestion signal, e.g.
// when Initial and Handshake packet protection keys are discarded.
func (c *Controller) DiscardPacket(id uint64) error {
	p, ok := c.packets[id]
	if !ok {
		return ErrUnknownPacket
	}
	delete(c.packets, id)
	if p.InFlight {
		c.bytesInFlight -= p.Bytes
	}
	return nil
}

func (c *Controller) modelRate() float64 {
	if c.v2 != nil && c.v2.bwLo > 0 {
		return min(c.maxBandwidth, c.v2.bwLo)
	}
	return c.maxBandwidth
}

func (c *Controller) boundedWindow(target int) int {
	v := c.v2
	if v != nil {
		if v.inflightHi > 0 {
			hi := v.inflightHi
			if c.state == ProbeRTT || (c.state == ProbeBW && v.phase == probeCruise) {
				hi -= int(headroom * float64(hi))
			}
			target = min(target, hi)
		}
		if v.inflightLo > 0 {
			target = min(target, v.inflightLo)
		}
	}
	return max(2*c.cfg.MaxDatagramSize, target)
}

// OnECN consumes only feedback already validated by the QUIC sender. A
// classic CE signal must reduce the sending rate even on non-L4S paths.
func (c *Controller) OnECN(sentAt, now time.Time, ce, marked uint64) {
	if marked == 0 || ce > marked {
		return
	}
	if c.v2 != nil {
		c.v2.ce = saturatingAdd(c.v2.ce, ce)
		c.v2.marked = saturatingAdd(c.v2.marked, marked)
	}
	if ce == 0 || !sentAt.After(c.lastCE) {
		return
	}
	c.lastCE = now
	c.aggregation = ackAggregation{}
	if c.v2 == nil {
		c.cwnd = max(2*c.cfg.MaxDatagramSize, c.cwnd/2)
		c.pacingRate *= 0.5
		c.ceUntil = now.Add(c.minRTT)
		c.ceRate = c.pacingRate
		return
	}
	v := c.v2
	frac := float64(ce) / float64(marked)
	v.reduce(c, 1-0.5*max(frac, v.ecnAlpha))
	if c.state == ProbeBW && v.phase == probeUp && frac > 0.5 {
		v.constrainProbe(c, c.cwnd, now)
	}
	c.updatePacingRate()
}

func (v *bbr2Model) reduce(c *Controller, factor float64) {
	if v.inflightLo == 0 {
		v.inflightLo = c.cwnd
	}
	v.inflightLo = max(2*c.cfg.MaxDatagramSize, v.inflightLatest, clampWindow(float64(v.inflightLo)*factor))
	if v.bwLo == 0 {
		v.bwLo = c.maxBandwidth
	}
	v.bwLo = max(v.bwLatest, v.bwLo*factor)
	c.cwnd = c.boundedWindow(c.cwnd)
}

func (v *bbr2Model) onLoss(c *Controller, p sentPacket, now time.Time) {
	v.lossBytes = min(math.MaxInt-v.lossBytes, p.Bytes) + v.lossBytes
	v.lossFlight = max(v.lossFlight, p.txInFlight, c.bytesInFlight+p.Bytes)
	if !v.lastLoss.Equal(now) {
		v.lossEvents++
		v.lastLoss = now
	}
	if float64(v.lossBytes) <= lossThreshold*float64(v.lossFlight) {
		return
	}
	if c.state == ProbeBW && (v.phase == probeUp || p.probe) && p.SentAt.After(c.lastHigh) {
		v.constrainProbe(c, v.lossFlight, now)
	} else if c.state == Startup && v.lossEvents >= 8 {
		c.fullBandwidthReached = true
		v.inflightHi = max(c.targetCwnd(1), 2*c.cfg.MaxDatagramSize)
	}
}

func (v *bbr2Model) constrainProbe(c *Controller, flight int, now time.Time) {
	c.lastHigh = now
	v.inflightHi = max(2*c.cfg.MaxDatagramSize, flight-v.lossBytes, clampWindow((1-beta)*float64(min(c.cwnd, c.targetCwnd(1)))))
	c.cwnd = c.boundedWindow(c.cwnd)
	v.enter(c, probeDown, now)
}

func (v *bbr2Model) round(c *Controller) {
	if v.marked > 0 {
		f := float64(v.ce) / float64(v.marked)
		v.ecnAlpha += (f - v.ecnAlpha) / 16
		if c.state == Startup && f > 0.5 {
			v.highECNRounds++
			if v.highECNRounds >= 2 {
				c.fullBandwidthReached = true
				v.inflightHi = max(2*c.cfg.MaxDatagramSize, c.targetCwnd(1))
			}
		} else {
			v.highECNRounds = 0
		}
	}
	if v.lossBytes > 0 && (c.state == ProbeRTT || (c.state == ProbeBW && v.phase != probeUp && v.phase != probeRefill)) {
		v.reduce(c, 1-beta)
	}
	v.bwLatest, v.inflightLatest = 0, 0
	v.lossBytes, v.lossEvents, v.lossFlight = 0, 0, 0
	v.ce, v.marked = 0, 0
}

func (v *bbr2Model) enter(c *Controller, phase probePhase, now time.Time) {
	v.phase, v.phaseRound = phase, c.roundCount
	c.probeBWStart = now
	switch phase {
	case probeDown:
		// Choose a wall-clock interval plus a shorter Reno-compatible
		// packet-round bound for paths with a small BDP.
		v.probeAt = now.Add(2*time.Second + time.Duration(rand.Int64N(int64(time.Second))))
		v.probeRound = c.roundCount + uint64(max(1, min(63, c.targetCwnd(1)/c.cfg.MaxDatagramSize)-rand.IntN(3)))
		v.probeUpRounds, v.probeUpAcked = 0, 0
	case probeCruise:
		// A timer can end drain without an ACK to refresh the window.
		c.cwnd = c.boundedWindow(c.cwnd)
	case probeRefill:
		v.bwLo, v.inflightLo = 0, 0
		if v.bwHi[1] > 0 {
			v.bwHi = [2]float64{v.bwHi[1], 0}
		}
	}
}

func (v *bbr2Model) advance(c *Controller, now time.Time) {
	switch v.phase {
	case probeDown, probeCruise:
		if !now.Before(v.probeAt) || c.roundCount >= v.probeRound {
			v.enter(c, probeRefill, now)
		} else if v.phase == probeDown && c.bytesInFlight <= c.targetCwnd(1) {
			v.enter(c, probeCruise, now)
		}
	case probeRefill:
		if c.roundCount > v.phaseRound {
			v.enter(c, probeUp, now)
		}
	case probeUp:
		if now.Sub(c.probeBWStart) >= c.minRTT && c.bytesInFlight >= c.targetCwnd(1.25) {
			v.enter(c, probeDown, now)
		}
	}
}

func (v *bbr2Model) onDelivery(c *Controller, p sentPacket, sample rateSample) {
	if sample.valid {
		v.bwLatest = max(v.bwLatest, float64(sample.bytes)/sample.duration.Seconds())
		v.inflightLatest = max(v.inflightLatest, int(min(sample.bytes, uint64(math.MaxInt))))
	}
	if c.state != ProbeBW || v.phase != probeUp || v.inflightHi == 0 || p.txInFlight+c.cfg.MaxDatagramSize < v.inflightHi {
		return
	}
	mss := c.cfg.MaxDatagramSize
	v.probeUpRounds = int(min(c.roundCount-v.phaseRound, 30))
	threshold := max(mss, c.cwnd>>v.probeUpRounds)
	v.probeUpAcked += min(math.MaxInt-v.probeUpAcked, p.Bytes)
	grow := (v.probeUpAcked / threshold) * mss
	v.probeUpAcked %= threshold
	v.inflightHi += min(math.MaxInt-v.inflightHi, grow)
}
