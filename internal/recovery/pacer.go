package recovery

import (
	"math"
	"time"
)

// pacer is a token bucket in bytes. A one-datagram reserve allows callers
// to ask when a full-size packet fits before constructing its header.
// Window and pacing checks are independent. PTO probes may run up debt.
type pacer struct {
	credit, rate float64
	last         time.Time
}

// NextSendTime reports when a paced packet may be sent, or zero if ready.
// The congestion window and anti-amplification limits still apply.
func (c *Controller) NextSendTime() time.Time { return c.nextPacingTime }

func (c *Controller) updatePacer(now time.Time, sent int) {
	p := &c.pacer
	mss := float64(c.Congestion.MSS)
	burst := min(10*mss, max(14720, 2*mss))
	if c.bbr != nil {
		burst = min(burst, max(2*mss, c.PacingRate()*0.001))
	}
	if p.last.IsZero() {
		p.credit, p.last = burst, now
	} else if now.After(p.last) {
		p.credit = min(burst, p.credit+now.Sub(p.last).Seconds()*p.rate)
		p.last = now
	}
	p.rate = c.PacingRate()
	p.credit -= float64(sent)
	c.nextPacingTime = time.Time{}
	if p.credit < mss && p.rate > 0 {
		ns := math.Ceil((mss - p.credit) / p.rate * float64(time.Second))
		delay := time.Duration(math.MaxInt64)
		if ns < float64(math.MaxInt64) {
			delay = time.Duration(ns)
		}
		c.nextPacingTime = p.last.Add(delay)
	}
}
