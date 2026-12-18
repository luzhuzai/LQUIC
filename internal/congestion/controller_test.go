package congestion

import (
	"math"
	"testing"
	"time"
)

func TestCubicLossWithPacketizationSlack(t *testing.T) {
	const mss = 1200
	for _, test := range []struct{ flight, want int }{
		{13200, 8400}, // a PTO probe must not inflate the reduction base
		{12000, 8400},
		{11790, 8400}, // ten slightly smaller datagrams
		{10801, 8400},
		{10800, 7560}, // an entire segment available
		{6000, 4200},
		{0, 2400},
	} {
		var c Cubic
		if got := c.Reduce(12000, test.flight, mss); got != test.want {
			t.Errorf("flight=%d: cwnd=%d want %d", test.flight, got, test.want)
		}
	}
}

func TestCubicFastConvergencePauseAndGrowth(t *testing.T) {
	var c Cubic
	now := time.Unix(1, 0)
	w := c.Reduce(12000, 12000, 1200)
	if w != 8400 || c.wMax != 10 {
		t.Fatalf("first reduction cwnd=%d max=%g", w, c.wMax)
	}
	want := 8400 + int(math.Floor(cubicAlpha*1200/7))
	w = c.Increase(now, 10*time.Millisecond, w, 1200, 1200)
	if w != want {
		t.Fatalf("Reno friendly increase %d want %d", w, want)
	}
	before := c
	c.Pause()
	afterIdle := c.Increase(now.Add(time.Hour), 10*time.Millisecond, w, 1200, 1200)
	noIdle := before.Increase(now, 10*time.Millisecond, w, 1200, 1200)
	if afterIdle != noIdle {
		t.Fatalf("cubic advanced while idle %d vs %d", afterIdle, noIdle)
	}
	if got := c.Reduce(9600, 9600, 1200); got != 6720 || math.Abs(c.wMax-6.8) > 1e-6 {
		t.Fatalf("fast convergence %d max %g", got, c.wMax)
	}
	w = c.Increase(now, 100*time.Millisecond, 6720, 1200, 1200)
	if got := c.Increase(now.Add(time.Hour), 100*time.Millisecond, w, 1200, 1200); got != w+600 {
		t.Fatalf("clamped target gave %d, want %d", got, w+600)
	}
}

func TestBBRDeliveryProbeAndPathReset(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		create := New
		if v2 {
			create = NewBBRv2
		}
		c, err := create(Config{MinRTTWindow: time.Second, ProbeRTTDuration: 50 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		now := time.Unix(1, 0)
		const rtt = 10 * time.Millisecond
		deliver := func(pn uint64, delay time.Duration) {
			t.Helper()
			if err := c.OnPacketSent(Packet{ID: pn, Bytes: 1200, SentAt: now, AckEliciting: true, InFlight: true}); err != nil {
				t.Fatal(err)
			}
			now = now.Add(delay)
			if err := c.OnPacketAcked(Ack{ID: pn, AckedAt: now, RTT: delay}); err != nil {
				t.Fatal(err)
			}
		}
		for i := uint64(0); i < 24; i++ {
			deliver(i, rtt)
		}
		if c.State() != ProbeBW || c.Bandwidth() != 120000 || len(c.bandwidthFilter) > 10 {
			t.Fatalf("v2=%v state=%s bw=%g", v2, c.State(), c.Bandwidth())
		}
		now = now.Add(time.Second)
		c.Tick(now)
		if c.State() != ProbeRTT || c.Cwnd() > 4800 {
			t.Fatalf("v2=%v ProbeRTT state=%s cwnd=%d", v2, c.State(), c.Cwnd())
		}
		deliver(24, 20*time.Millisecond)
		now = now.Add(50 * time.Millisecond)
		c.Tick(now)
		if c.State() != ProbeBW || c.minRTT != 20*time.Millisecond {
			t.Fatalf("v2=%v after probing state=%s min=%v", v2, c.State(), c.minRTT)
		}
		c.ResetPath(now)
		if c.State() != Startup || c.Cwnd() != 12000 || c.Bandwidth() != 0 || c.PacingRate() <= 0 || (c.v2 != nil) != v2 {
			t.Fatal("did not restore initial path model")
		}
	}
}

func TestBBRv1AdoptsOutstandingPackets(t *testing.T) {
	const cwnd, rate, rtt = 8400, 525000, 20 * time.Millisecond
	now := time.Unix(1, 0)
	c, err := NewFromWindow(Config{InitialCongestionWindow: cwnd}, now, rtt, rate)
	if err != nil {
		t.Fatal(err)
	}
	old := Packet{ID: 1, Bytes: 900, SentAt: now.Add(-rtt / 2), InFlight: true, AckEliciting: true}
	if err := c.AdoptPacket(old); err != nil {
		t.Fatal(err)
	}
	if err := c.AdoptPacket(old); err != ErrDuplicatePacket {
		t.Fatalf("duplicate adoption returned %v", err)
	}
	old.ID, old.Bytes = 2, 1100
	if err := c.AdoptPacket(old); err != nil {
		t.Fatal(err)
	}
	if c.BytesInFlight() != 2000 || c.Cwnd() != cwnd || c.PacingRate() != rate || c.Bandwidth() != 0 {
		t.Fatalf("after adoption: flight=%d cwnd=%d rate=%g bw=%g", c.BytesInFlight(), c.Cwnd(), c.PacingRate(), c.Bandwidth())
	}

	// Delayed feedback for the old flight overlaps the first real rate sample.
	if err := c.OnPacketSent(Packet{ID: 3, Bytes: 1200, SentAt: now, InFlight: true, AckEliciting: true}); err != nil {
		t.Fatal(err)
	}
	ack := Ack{ID: 1, AckedAt: now.Add(rtt / 2), RTT: rtt}
	if err := c.OnPacketAcked(ack); err != nil {
		t.Fatal(err)
	}
	if err := c.OnPacketAcked(ack); err != ErrUnknownPacket || c.BytesInFlight() != 2300 {
		t.Fatalf("duplicate ACK: err=%v flight=%d", err, c.BytesInFlight())
	}
	if err := c.OnPacketLost(2, ack.AckedAt); err != nil {
		t.Fatal(err)
	}
	if err := c.OnPacketLost(2, ack.AckedAt); err != ErrUnknownPacket || c.BytesInFlight() != 1200 {
		t.Fatalf("duplicate loss: err=%v flight=%d", err, c.BytesInFlight())
	}
	if c.Bandwidth() != 0 || c.Cwnd() != cwnd || c.PacingRate() != rate {
		t.Fatalf("old flight changed model: bw=%g cwnd=%d rate=%g", c.Bandwidth(), c.Cwnd(), c.PacingRate())
	}
	if err := c.OnPacketAcked(Ack{ID: 3, AckedAt: now.Add(rtt), RTT: rtt}); err != nil {
		t.Fatal(err)
	}
	if c.BytesInFlight() != 0 || c.Bandwidth() != 1200/rtt.Seconds() {
		t.Fatalf("first rate sample: flight=%d bw=%g", c.BytesInFlight(), c.Bandwidth())
	}
}

func TestBBR2ProbeCycleAndBounds(t *testing.T) {
	c, err := NewBBRv2(Config{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(100, 0)
	c.minRTT, c.maxBandwidth, c.fullBandwidthReached = 10*time.Millisecond, 600000, true
	c.enter(ProbeBW, now)
	v := c.v2
	if v.phase != probeDown || c.pacingGain() != 0.75 {
		t.Fatal("probe must begin by draining")
	}
	c.Tick(now)
	if v.phase != probeCruise {
		t.Fatal("not cruising below BDP")
	}
	now = now.Add(3 * time.Second)
	c.Tick(now)
	if v.phase != probeRefill {
		t.Fatal("did not refill")
	}
	for i := uint64(0); i < 10; i++ {
		if err := c.OnPacketSent(Packet{ID: i, Bytes: 1200, SentAt: now, InFlight: true, AckEliciting: true}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(c.minRTT)
	if err := c.OnPacketAcked(Ack{ID: 0, RTT: c.minRTT, AckedAt: now}); err != nil {
		t.Fatal(err)
	}
	if v.phase != probeUp || c.pacingGain() != 1.25 {
		t.Fatal("no up probe after refill round")
	}
	if err := c.OnPacketLost(9, now); err != nil {
		t.Fatal(err)
	}
	if v.phase != probeDown || v.inflightHi == 0 || c.Cwnd() > v.inflightHi {
		t.Fatalf("loss failed to limit flight %+v", v)
	}
	c.OnECN(now, now.Add(c.minRTT), 1, 2)
	if v.inflightLo == 0 || v.bwLo == 0 || c.Cwnd() > v.inflightLo {
		t.Fatalf("CE failed to bound probe %+v", v)
	}
	if err := c.DiscardPacket(1); err != nil {
		t.Fatal(err)
	}
	if c.BytesInFlight() != 7*1200 {
		t.Fatal(c.BytesInFlight())
	}
}

func TestAppLimitedDoesNotExitStartup(t *testing.T) {
	for _, create := range []func(Config) (*Controller, error){New, NewBBRv2} {
		c, err := create(Config{})
		if err != nil {
			t.Fatal(err)
		}
		c.SetAppLimited(true)
		now := time.Unix(10, 0)
		for i := uint64(0); i < 7; i++ {
			if err := c.OnPacketSent(Packet{ID: i, Bytes: 1200, SentAt: now, InFlight: true, AckEliciting: true}); err != nil {
				t.Fatal(err)
			}
			now = now.Add(time.Millisecond)
			if err := c.OnPacketAcked(Ack{ID: i, AckedAt: now, RTT: time.Millisecond}); err != nil {
				t.Fatal(err)
			}
		}
		if c.State() != Startup || c.Cwnd() != 12000 {
			t.Fatalf("app-limited state=%s cwnd=%d", c.State(), c.Cwnd())
		}
	}
}

func TestBBRv1ProbeRTTPreservesBandwidthWindow(t *testing.T) {
	const rtt = 2 * time.Millisecond
	c, err := New(Config{MinRTTWindow: time.Second, ProbeRTTDuration: 100 * rtt})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1, 0)
	var id uint64
	send := func() {
		t.Helper()
		id++
		if err := c.OnPacketSent(Packet{ID: id, Bytes: 1200, SentAt: now, AckEliciting: true, InFlight: true}); err != nil {
			t.Fatal(err)
		}
	}
	ack := func(n uint64) {
		t.Helper()
		now = now.Add(rtt)
		for i := id - n + 1; i <= id; i++ {
			if err := c.OnPacketAcked(Ack{ID: i, AckedAt: now, RTT: rtt}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for range 12 {
		for range 10 {
			send()
		}
		ack(10)
	}
	bw, cwnd := c.Bandwidth(), c.Cwnd()
	if c.State() != ProbeBW || bw != 6e6 || cwnd <= 4800 {
		t.Fatalf("before probe: state=%v bw=%g cwnd=%d", c.State(), bw, cwnd)
	}
	now = now.Add(time.Second)
	c.Tick(now)
	if c.State() != ProbeRTT || c.Cwnd() != 4800 {
		t.Fatalf("expected ProbeRTT, got %v cwnd=%d", c.State(), c.Cwnd())
	}
	for range 99 {
		send()
		ack(1)
	}
	send() // This packet's ACK arrives after the timer exits ProbeRTT.
	c.Tick(now.Add(rtt))
	ack(1)
	if c.State() != ProbeBW || c.Bandwidth() != bw || c.Cwnd() < cwnd {
		t.Fatalf("after probe: state=%v bw=%g cwnd=%d", c.State(), c.Bandwidth(), c.Cwnd())
	}
	// The old maximum must still expire after ten ordinary delivery rounds.
	for i := 1; i <= bandwidthFilterRounds; i++ {
		send()
		ack(1)
		want := bw
		if i == bandwidthFilterRounds {
			want = 6e5
		}
		if c.Bandwidth() != want || len(c.bandwidthFilter) > bandwidthFilterRounds {
			t.Fatalf("round=%d bw=%g want=%g filter=%v", i, c.Bandwidth(), want, c.bandwidthFilter)
		}
	}
}
