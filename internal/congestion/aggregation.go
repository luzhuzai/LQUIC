package congestion

import "time"

// ackAggregation tracks how much feedback arrives in bursts. Two five-round
// maxima retain recent gaps without allocating per ACK.
type ackAggregation struct {
	last           time.Time
	backlog        float64
	rounds         uint8
	peak, previous int
}

func (a *ackAggregation) nextRound() {
	a.rounds++
	if a.rounds == bandwidthFilterRounds/2 {
		a.previous, a.peak, a.rounds = a.peak, 0, 0
	}
}

// Drain a virtual ACK queue at the measured delivery rate. Only the excess
// beyond a normally spaced packet needs extra flight during inter-ACK gaps.
// This allowance never feeds back into the pacing rate or the probe targets.
func (a *ackAggregation) update(now time.Time, acked int, sample rateSample, c *Controller) int {
	rate := c.modelRate()
	if sample.valid && !sample.appLimited && acked > 0 {
		if !a.last.IsZero() && !now.Before(a.last) {
			a.backlog = max(0, a.backlog-rate*now.Sub(a.last).Seconds())
		} else {
			a.backlog = 0
		}
		a.last = now
		a.backlog = min(a.backlog+float64(acked), float64(c.cwnd))
		a.peak = max(a.peak, clampWindow(a.backlog)-c.cfg.MaxDatagramSize)
	}
	// At most one additional BDP, 100 ms of data or the current window.
	limit := clampWindow(rate * min(c.minRTT, 100*time.Millisecond).Seconds())
	return min(c.cwnd, limit, max(a.peak, a.previous))
}
