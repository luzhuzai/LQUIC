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
	backoffNum = 7
	backoffDen = 10
	cubicBeta  = float64(backoffNum) / backoffDen
	cubicAlpha = 3 * (1 - cubicBeta) / (1 + cubicBeta)
)

// Reduce starts a new epoch after loss or CE. A fractional segment left
// in the window cannot accommodate another full datagram. In that case
// use the congestion window as permitted by RFC 9438 §4.6. Recovery
// suppresses growth for application-limited packets and underused flights.
// Otherwise keep using flight size to avoid retaining an idle window.
func (c *Cubic) Reduce(window, flight, mss int) int {
	c.prior = float64(window) / float64(mss)
	if c.prior < c.wMax {
		c.wMax = c.prior * (1 + cubicBeta) / 2
	} else {
		c.wMax = c.prior
	}
	c.epoch = time.Time{}
	c.fraction = 0
	if window-flight < mss {
		flight = window
	}
	return max(2*mss, Backoff70(flight))
}

// Backoff70 retains seven tenths of the byte window for Reno and CUBIC.
// Divide first to avoid integer overflow and round down exactly once.
func Backoff70(window int) int {
	return window/backoffDen*backoffNum + window%backoffDen*backoffNum/backoffDen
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
