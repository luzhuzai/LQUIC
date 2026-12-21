package transport

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestBulkWindowRequiresPersistentDelay(t *testing.T) {
	var w bulkWindow
	now := time.Unix(10, 0)
	sample := func(rtt time.Duration) {
		w.observe(now, 200000, rtt, 500*time.Microsecond)
		now = now.Add(time.Millisecond)
	}
	for _, d := range []int{5, 5, 5, 1, 5, 5, 5} {
		sample(time.Duration(d) * time.Millisecond)
	}
	if w.target != 0 {
		t.Fatal("single delayed interval limited transmission")
	}
	sample(5 * time.Millisecond)
	sample(5 * time.Millisecond)
	want := 400000 + 2*bulkTurn
	if w.target != want || w.hold(want-1) || !w.hold(want) || !w.hold(want-bulkTurn+1) || w.hold(want-bulkTurn) {
		t.Fatalf("incorrect refill threshold %+v", w)
	}
	sample(time.Millisecond)
	sample(time.Millisecond)
	if w.target != want+bulkTurn {
		t.Fatal("clean interval should allow a further batch")
	}
	now = now.Add(100 * time.Millisecond)
	sample(time.Millisecond)
	if w.target != 0 || w.waiting || w.queued {
		t.Fatal("stale limit survived idle")
	}
}

func TestBulkWindowLongPath(t *testing.T) {
	var w bulkWindow
	now := time.Unix(10, 0)
	for i := 0; i <= 100; i++ {
		w.observe(now, 200000, 95*time.Millisecond, 50*time.Millisecond)
		now = now.Add(time.Millisecond)
	}
	if w.target < 20000000 {
		t.Fatalf("window %d below twice BDP", w.target)
	}
}

func TestBulkWindowExemptions(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	cc := c.recovery
	cc.RTT = recovery.RTTStats{Latest: 4 * time.Millisecond, Min: 500 * time.Microsecond, Initialized: true}
	cc.Congestion.BytesInFlight = bulkFloor
	now := time.Now()
	for _, mode := range []string{"auto", "reno", "bbr", "cubic"} {
		c.cfg.CongestionControl = mode
		c.observeBulk(now, bulkFloor+1, false)
		if c.bulk != nil {
			t.Fatal(mode)
		}
	}
	c.cfg.CongestionControl = ""
	c.observeBulk(now, bulkFloor, false)
	if c.bulk != nil {
		t.Fatal("duplicate ACK")
	}
	c.observeBulk(now, bulkFloor+1, false)
	c.bulk.target = bulkFloor
	q := queuedFrame{level: tlsquic.LevelApplication, frame: &flightStream{StreamFrame: wire.StreamFrame{Data: make([]byte, 1300)}}}
	c.pending = []queuedFrame{q, q}
	if !c.holdBulkLocked() || !c.bulk.confirmed {
		t.Fatal("missing bulk hold")
	}
	c.streamPriorities = map[uint64]StreamPriority{3: {Urgency: 0}}
	if !c.holdBulkLocked() {
		t.Fatal("idle priority stream disabled bulk scheduling")
	}
	c.streamPriorities[0] = StreamPriority{Urgency: 1}
	c.bulk.confirmed = false
	if c.holdBulkLocked() || c.bulk.confirmed {
		t.Fatal("active priority stream held")
	}
	c.streamPriorities = nil
	for _, v := range []wire.Frame{wire.PingFrame{}, &flightStream{StreamFrame: wire.StreamFrame{Fin: true}}, wire.StreamFrame{Data: make([]byte, 1300)}} {
		c.pending = append(c.pending[:2], queuedFrame{level: tlsquic.LevelApplication, frame: v})
		if c.holdBulkLocked() {
			t.Fatalf("held control, short or requeued data %T", v)
		}
	}
	c.observeBulk(now, bulkFloor+1, true)
	if *c.bulk != (bulkWindow{}) {
		t.Fatal("loss should reset estimate")
	}
	c.bulk.target = bulkFloor
	cc.Congestion.BytesInFlight = 0
	c.observeBulk(now, bulkFloor, false)
	if *c.bulk != (bulkWindow{}) {
		t.Fatal("drained flight retained estimate")
	}
}

// Hold real queued frames while separately draining a pure ACK and a PTO.
// A subsequent credit update must release the same queue without a timer.
func TestBulkWindowAllowsFeedbackWhileHeld(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.handshakeConfirmed = true
		cc := c.recovery
		cc.Congestion.Window = 2 * bulkFloor
		cc.Congestion.BytesInFlight = bulkFloor
		c.bulk = &bulkWindow{target: bulkFloor}
		if _, err := st.WriteFinal(make([]byte, 3200)); err != nil {
			t.Fatal(err)
		}
		s := &c.spaces[2]
		s.record(0, time.Now())
		s.scheduleAck(time.Now(), true, 0)
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		if c.more || !c.pacingDue.IsZero() || s.ackPending || len(c.pending) < 2 || c.perf.ACKOnly != 1 || len(c.out) != 1 {
			t.Fatal("blocked feedback or busy loop", len(c.pending), len(c.out))
		}
		if err := c.sendPTOProbeLocked(2); err != nil || len(c.out) != 2 {
			t.Fatal("PTO blocked", err)
		}
		cc.Congestion.BytesInFlight = bulkFloor - bulkTurn
		if err := c.flushLocked(); err != nil || len(c.pending) != 0 || len(c.out) <= 2 {
			t.Fatal("data did not resume", err, len(c.pending))
		}
	})
}

func TestBulkWindowSingleRefillHint(t *testing.T) {
	now := time.Unix(77, 0)
	const base = time.Millisecond
	var w bulkWindow
	for i := 0; i < 5; i++ {
		w.observe(now, 100000, 4*time.Millisecond, base)
		now = now.Add(time.Millisecond)
	}
	if w.target < bulkFloor || !w.hold(w.target) {
		t.Fatal(w)
	}
	w.confirmed = true // a non-exempt batch hit this limit
	active := w
	w.drain(now)
	w.drain(now.Add(20 * time.Millisecond))
	if w.hint != active.target+bulkTurn || w.target != 0 || w.waiting || w.hold(2*bulkFloor) {
		t.Fatal("drained flow still held or hint missing", w)
	}
	for _, tc := range []struct{ gap, rtt time.Duration }{{250 * time.Millisecond, base}, {time.Millisecond, 3 * time.Millisecond}} {
		test := w
		test.observe(now.Add(tc.gap), 100000, tc.rtt, tc.rtt)
		if test.target != 0 || test.inherited || test.hint != 0 {
			t.Fatal("ineligible path reused hint", test)
		}
	}
	idle := active
	idle.drain(now.Add(22 * time.Millisecond))
	if idle != (bulkWindow{}) {
		t.Fatal("stale estimate", idle)
	}
	now = now.Add(150 * time.Millisecond)
	w.observe(now, 100000, base, base)
	if w.target != active.target+bulkTurn || !w.inherited || !w.hold(w.target) {
		t.Fatal(w)
	}
	used := w
	used.drain(now)
	if used != (bulkWindow{}) {
		t.Fatal("inherited hint refreshed without new measurement", used)
	}
	w.observe(now.Add(2*time.Millisecond), 100000, base, base)
	if w.target != 0 || w.waiting || w.inherited {
		t.Fatal("clean interval did not clear hint", w)
	}
}

func TestBulkHintInvalidatedOnLoss(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.bulk = &bulkWindow{hint: bulkFloor, revisitUntil: time.Now().Add(time.Second)}
	c.observeBulk(time.Now(), bulkFloor, true)
	if *c.bulk != (bulkWindow{}) {
		t.Fatal("loss left a refill hint")
	}
}
