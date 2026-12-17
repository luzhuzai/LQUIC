package congestion

import (
	"math"
	"time"
)

// Cubic implements RFC 9438 congestion avoidance. The QUIC recovery layer
// handles slow start, marking one congestion event per recovery period, and
// the minimum window. Window sizes here are bytes except for the time curve,
// which uses segments and seconds.
type Cubic struct {
	epoch                               time.Time
	wMax, prior, k, estimated, fraction float64
	lastUpdate                          time.Time
	limited                             bool
}

const (
	cubicC     = 0.4
	cubicBeta  = 0.7
	cubicAlpha = 3 * (1 - cubicBeta) / (1 + cubicBeta)
)

// Reduce starts a new epoch after loss or CE. The decrease uses actual
// flight size so a previously idle sender doesn't retain an oversized cwnd.
func (c *Cubic) Reduce(window, flight, mss int) int {
	c.prior = float64(window) / float64(mss)
	if c.prior < c.wMax {
		c.wMax = c.prior * (1 + cubicBeta) / 2
	} else {
		c.wMax = c.prior
	}
	c.epoch = time.Time{}
	c.fraction = 0
	return max(2*mss, int(float64(min(window, flight))*cubicBeta))
}

// Pause prevents application-limited time from advancing the cubic curve.
func (c *Cubic) Pause() { c.limited = true }

// Increase processes the bytes covered by one newly received ACK.
func (c *Cubic) Increase(now time.Time, rtt time.Duration, window, acked, mss int) int {
	if acked <= 0 || window <= 0 || mss <= 0 {
		return window
	}
	w := float64(window) / float64(mss)
	if c.epoch.IsZero() {
		c.epoch = now
		c.wMax = max(w, c.wMax)
		c.k = math.Cbrt((c.wMax - w) / cubicC)
		c.estimated = w
	} else if c.limited && now.After(c.lastUpdate) {
		c.epoch = c.epoch.Add(now.Sub(c.lastUpdate))
	}
	c.limited = false
	c.lastUpdate = now
	t := max(0, now.Sub(c.epoch).Seconds())
	curve := func(t float64) float64 {
		u := t - c.k
		return cubicC*u*u*u + c.wMax
	}
	alpha := cubicAlpha
	if c.estimated >= c.prior {
		alpha = 1
	}
	c.estimated += alpha * float64(acked) / float64(window)
	if curve(t) < c.estimated {
		c.fraction = 0
		return max(window, clampWindow(c.estimated*float64(mss)))
	}
	target := min(1.5*w, max(w, curve(t+rtt.Seconds())))
	inc := (target-w)/w*float64(acked) + c.fraction
	c.fraction = inc - math.Floor(inc)
	return clampWindow(float64(window) + inc)
}

func clampWindow(v float64) int {
	if v >= float64(math.MaxInt) {
		return math.MaxInt
	}
	return int(v)
}
