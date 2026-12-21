package transport

import (
	"math"
	"time"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
)

// bulkWindow bounds the live resend buffer in a sustained transfer. NewReno
// owns transmission credit. This additional scheduler limit can only defer
// a batch, and never changes loss handling, recovery state or PTO credit.
type bulkWindow struct {
	start, last                 time.Time
	low                         time.Duration
	delivered, previous, target int
	queued, waiting             bool
}

const (
	bulkTurn  = 48 << 10
	bulkFloor = 8 * bulkTurn
)

// Sample only clean intervals. Account for newly delivered bytes rather than
// the width of ACK ranges, which may include ACK-only packets and duplicates.
func (c *Connection) observeBulk(now time.Time, before int, lost bool) {
	cc := c.recovery
	after := cc.BytesInFlight()
	w := c.bulk
	if after < bulkFloor/2 || lost {
		if w != nil && (!w.last.IsZero() || w.target != 0) {
			*w = bulkWindow{}
		}
		return
	}
	if before <= after || !c.handshakeConfirmed || c.scheduler == nil || c.mp != nil ||
		(c.cfg.CongestionControl != "" && c.cfg.CongestionControl != "newreno") {
		return
	}
	rtt := cc.RTT
	if !rtt.Initialized || rtt.Min <= 0 || rtt.Latest <= 0 {
		return
	}
	if w == nil {
		w = &bulkWindow{}
		c.bulk = w
	}
	w.observe(now, before-after, rtt.Latest, rtt.Min)
}

func (w *bulkWindow) observe(now time.Time, delivered int, sample, base time.Duration) {
	interval := max(2*time.Millisecond, base)
	if w.last.IsZero() || now.Sub(w.last) > max(20*time.Millisecond, 4*interval) {
		*w = bulkWindow{start: now, last: now, low: sample}
		return
	}
	w.last = now
	w.low = min(w.low, sample)
	w.delivered += delivered
	elapsed := now.Sub(w.start)
	if elapsed < interval {
		return
	}

	// Keep two propagation delays, a scheduler margin and two refill turns.
	// Use the better of adjacent windows so that one slow ACK train does
	// not starve the sender. A single transient delay cannot start a hold.
	estimate := int(min(float64(math.MaxInt/2), float64(w.delivered)*(2*float64(base)+float64(time.Millisecond))/float64(elapsed)))
	queued := w.low > base+max(time.Millisecond, base/2)
	if queued && w.queued {
		w.target = max(bulkFloor, max(w.previous, estimate)+2*bulkTurn)
	} else if !queued && w.target != 0 && w.target <= math.MaxInt-bulkTurn {
		// Let a clean path probe again, without releasing a whole cwnd.
		w.target += bulkTurn
	}
	w.queued, w.previous = queued, estimate
	w.start, w.delivered, w.low = now, 0, time.Duration(1<<63-1)
}

func (w *bulkWindow) hold(flight int) bool {
	if w == nil || w.target == 0 {
		return false
	}
	if flight >= w.target {
		w.waiting = true
	}
	if flight <= w.target-bulkTurn {
		w.waiting = false
	}
	return w.waiting
}

// Let the normal scheduler run if any latency-sensitive work is queued.
// Incoming ACKs reopen the gate. Do not set more or arm a polling timer.
func (c *Connection) holdBulkLocked() bool {
	if c.bulk == nil || c.state != StateEstablished || c.mp != nil || c.scheduler == nil ||
		c.paths.candidate != nil ||
		len(c.pending) < 2 || len(c.pending) > maxPending || !c.bulk.hold(c.recovery.BytesInFlight()) {
		return false
	}
	// A persistent QPACK stream can have priority even when idle.
	// Only the streams in this batch should affect its eligibility.
	var previous *flightStream
	for _, q := range c.pending {
		f, ok := q.frame.(*flightStream)
		if !ok || q.level != tlsquic.LevelApplication || f.Offset == 0 && (f.Fin || len(f.Data) < 1024) {
			return false
		}
		if len(c.streamPriorities) != 0 && (previous == nil || previous.StreamID != f.StreamID) {
			if _, set := c.streamPriorities[f.StreamID]; set {
				return false
			}
			previous = f
		}
	}
	return true
}
