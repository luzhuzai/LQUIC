package recovery

import (
	"time"

	"github.com/luzhuzai/LQUIC/internal/congestion"
)

const (
	autoMinBBRRTT     = 10 * time.Millisecond
	autoLossThreshold = 0.005
)

// Auto is intentionally conservative. Loss without much RTT inflation is
// evidence for a trial of BBRv1, never proof of a particular link type.
// Keep the decision state per path, with no history proportional to traffic.
type autoControl struct {
	switches uint64
	retryAt  time.Time
	rtt      autoRTT

	autoWindow

	lastLoss time.Time

	lossWindows, cleanWindows, queuedWindows int
}

type autoWindow struct {
	start                  time.Time
	acked, lost, elevated  int
	lowRTT                 time.Duration
	reordered, smallFlight bool
}

// Keep the policy's estimate independent of the RTT used by loss detection.
// A route can change without the address changing. Accept a higher floor
// only after five seconds of stable window minima including a small flight.
// An occasional delayed ACK should neither raise the floor nor restart
// the whole observation period.
type autoRTT struct {
	base, low, high time.Duration
	since           time.Time
	smallFlight     bool
}

func (r *autoRTT) update(now time.Time, sample time.Duration, smallFlight bool) {
	if sample <= 0 {
		return
	}
	if sample <= r.base {
		*r = autoRTT{base: sample}
		return
	}
	low, high := min(r.low, sample), max(r.high, sample)
	if r.since.IsZero() || high-low > max(2*time.Millisecond, low/8) {
		r.low, r.high, r.since, r.smallFlight = sample, sample, now, smallFlight
		return
	}
	r.low, r.high = low, high
	r.smallFlight = r.smallFlight || smallFlight
	if r.smallFlight && now.Sub(r.since) >= 5*time.Second {
		*r = autoRTT{base: low}
	}
}

// EnableAuto selects a NewReno sender that can hand off to BBRv1 and back.
func (c *Controller) EnableAuto() error {
	if err := c.selectWindowController(); err != nil {
		return err
	}
	c.auto = new(autoControl)
	return nil
}

func (c *Controller) ActiveCongestionControl() string {
	switch {
	case c.bbr != nil:
		if c.bbr.IsBBRv2() {
			return "bbr2"
		}
		return "bbr"
	case c.cubic != nil:
		return "cubic"
	case c.reno:
		return "reno"
	default:
		return "newreno"
	}
}

func (c *Controller) CongestionSwitches() uint64 {
	if c.auto != nil {
		return c.auto.switches
	}
	return 0
}

func autoSample(p SentPacket) bool {
	return p.InFlight && p.AckEliciting && !p.AppLimited && !p.MTUProbe && !p.Early && p.Bytes > 0
}

// Use the pre-ACK flight and window for both sides of the loss ratio.
// Pacing can keep an otherwise busy sender below half a window.
func (c *Controller) autoEligible(space Space, flight int, now time.Time) bool {
	return space == Application && c.handshakeConfirmed && !now.Before(c.auto.retryAt) &&
		(c.bbr != nil || flight >= c.Congestion.Window/2 || !c.PacingReady(now))
}

func (a *autoControl) noteLoss(lost []SentPacket, now time.Time) {
	for _, p := range lost {
		if autoSample(p) {
			// Loss may arrive before the first eligible ACK. Bound its age too.
			if a.start.IsZero() {
				a.start = now
			}
			a.lost++
		}
	}
}

// Called after the old controller's ACK processing. Timer losses accumulate
// in the same observation window as ACK-triggered losses.
func (c *Controller) observeAuto(acked []SentPacket, now time.Time, sample time.Duration, flight int) {
	a := c.auto
	n := 0
	for _, p := range acked {
		if autoSample(p) {
			n++
		}
	}
	if n == 0 {
		return
	}
	if a.rtt.base == 0 {
		a.rtt.base = c.RTT.Min
	}
	width := max(250*time.Millisecond, multiplyDurationSaturated(a.rtt.base, 4))
	if a.start.IsZero() {
		a.start = now
	} else if now.Sub(a.start) > multiplyDurationSaturated(width, 4) {
		// Bound the age of evidence even if individual ACKs trickle in.
		*a = autoControl{switches: a.switches, rtt: autoRTT{base: a.rtt.base}}
		a.start = now
	}
	if sample > 0 && (a.lowRTT == 0 || sample < a.lowRTT) {
		a.lowRTT = sample
	}
	a.smallFlight = a.smallFlight || flight <= saturatingMulInt(c.Congestion.MSS, 16)
	a.acked += n
	if c.RTT.Smoothed-a.rtt.base > max(4*time.Millisecond, a.rtt.base/4) {
		a.elevated += n
	}
	if now.Sub(a.start) < width || a.acked < 32 {
		return
	}
	w := a.autoWindow
	a.autoWindow = autoWindow{start: now}
	a.rtt.update(now, w.lowRTT, w.smallFlight)
	c.evaluateAuto(w, now)
}

func (c *Controller) evaluateAuto(w autoWindow, now time.Time) {
	a := c.auto
	base := a.rtt.base
	if c.bbr == nil {
		// Short paths and queue growth favor NewReno. Require loss of
		// at least 0.5% in two of three windows, including the latest.
		if w.reordered || w.lowRTT == 0 || base < autoMinBBRRTT || w.elevated > w.acked/4 {
			a.lossWindows = 0
			return
		}
		a.lossWindows = (a.lossWindows << 1) & 0b111
		if float64(w.lost) >= autoLossThreshold*float64(w.acked+w.lost) {
			// A single loss burst can straddle a window boundary.
			if a.lossWindows != 0 && c.Congestion.recoveryStart.Sub(a.lastLoss) >= base {
				c.startAutoBBR(now)
				return
			}
			a.lossWindows |= 1
			a.lastLoss = c.Congestion.recoveryStart
		}
		return
	}

	// Return sooner on queue growth than on an improvement. Don't
	// interpret the deliberately small ProbeRTT flight as recovery.
	if c.bbr.State() == congestion.ProbeRTT {
		a.cleanWindows, a.queuedWindows = 0, 0
		return
	}
	if w.elevated > w.acked/2 {
		a.queuedWindows++
	} else {
		a.queuedWindows = 0
	}
	if w.lost == 0 {
		a.cleanWindows++
	} else {
		a.cleanWindows = 0
	}
	if a.queuedWindows >= 2 || a.cleanWindows >= 6 || base < autoMinBBRRTT {
		c.returnToNewReno(now)
	}
}

func (c *Controller) startAutoBBR(now time.Time) {
	b, err := congestion.NewFromWindow(congestion.Config{
		MaxDatagramSize:         c.Congestion.MSS,
		InitialCongestionWindow: c.Congestion.Window,
	}, now, c.auto.rtt.base, c.PacingRate())
	if err != nil {
		return
	}
	// Build the model off to the side. A failed import must not disturb
	// the live packet history, loss alarms, recovery epoch or pacer debt.
	for i := range c.spaces {
		for j := range c.spaces[i].sent {
			if err := b.AdoptPacket(c.spaces[i].sent[j].bbrPacket(Space(i))); err != nil {
				return
			}
		}
	}
	if b.BytesInFlight() != c.BytesInFlight() {
		return
	}
	b.SetAppLimited(c.appLimited)
	c.bbr = b
	c.avoidanceRemainder = 0
	*c.auto = autoControl{switches: c.auto.switches + 1, rtt: autoRTT{base: c.auto.rtt.base}}
}

// Also inhibit a trial after validated CE or persistent congestion, even
// when NewReno is already active.
func (c *Controller) returnToNewReno(now time.Time) {
	a := c.auto
	*a = autoControl{switches: a.switches, retryAt: now.Add(2 * time.Second), rtt: autoRTT{base: a.rtt.base}}
	if c.bbr == nil {
		return
	}
	// NewReno paces at 1.25 windows per RTT. Match or reduce the old
	// rate instead of releasing BBR's entire two-BDP window at once.
	w := c.Congestion.Window
	if limit := c.PacingRate() * c.RTT.Smoothed.Seconds() / windowPacingGain; limit < float64(w) {
		w = max(saturatingMulInt(c.Congestion.MSS, 2), int(limit))
	}
	c.bbr = nil
	c.Congestion.Window, c.Congestion.SlowStartThresh = w, w
	c.avoidanceRemainder = 0
	a.switches++
}
