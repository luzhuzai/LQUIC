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
	// Only a hold backed by fresh delay measurements can seed a hint.
	revisitUntil         time.Time
	hint                 int
	confirmed, inherited bool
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
	if lost || c.paths.candidate != nil {
		if w != nil {
			*w = bulkWindow{}
		}
		return
	}
	if after < bulkFloor/2 {
		if w != nil {
			w.drain(now)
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

// A short burst can drain before a new delay estimate is available.
// Carry a single refill hint across that gap, never the waiting state.
func (w *bulkWindow) drain(now time.Time) {
	if w.last.IsZero() && w.target == 0 {
		return
	}
	next := bulkWindow{}
	if w.confirmed && w.target >= bulkFloor && w.target < math.MaxInt-bulkTurn &&
		now.Sub(w.last) <= 20*time.Millisecond {
		next.hint = w.target + bulkTurn
		next.revisitUntil = now.Add(250 * time.Millisecond)
	}
	*w = next
}

func (w *bulkWindow) observe(now time.Time, delivered int, sample, base time.Duration) {
	interval := max(2*time.Millisecond, base)
	if w.last.IsZero() || now.Sub(w.last) > max(20*time.Millisecond, 4*interval) {
		next := bulkWindow{start: now, last: now, low: sample}
		if w.hint != 0 && now.Before(w.revisitUntil) && base <= 2*time.Millisecond {
			next.target, next.inherited = w.hint, true
		}
		*w = next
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
		w.inherited = false
		w.target = max(bulkFloor, max(w.previous, estimate)+2*bulkTurn)
	} else if !queued && w.inherited {
		w.target, w.inherited, w.waiting = 0, false, false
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
	// Exempt batches cannot justify a limit in a future burst.
	c.bulk.confirmed = !c.bulk.inherited
	return true
}
