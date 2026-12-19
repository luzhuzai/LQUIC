package congestion

import (
	"testing"
	"time"
)

// Drive the controller with an unqueued 500us RTT, 24 MB/s path.
type shortPath struct {
	*Controller
	t         *testing.T
	now       time.Time
	id, acked uint64
}

const (
	shortRTT = 500 * time.Microsecond
	shortBW  = 24e6
	datagram = 1200
	shortBDP = 10 * datagram
)

func newShortPath(t *testing.T, v2 bool) *shortPath {
	t.Helper()
	create := New
	if v2 {
		create = NewBBRv2
	}
	c, err := create(Config{MaxDatagramSize: datagram})
	if err != nil {
		t.Fatal(err)
	}
	p := &shortPath{Controller: c, t: t, now: time.Unix(120, 0)}
	c.updateRTT(shortRTT, p.now)
	c.updateBandwidth(rateSample{bytes: shortBDP, duration: shortRTT, valid: true}, p.now)
	c.fullBandwidthReached, c.cwnd = true, 2*shortBDP
	c.enter(ProbeBW, p.now)
	return p
}
func (p *shortPath) send(n int) {
	p.t.Helper()
	for range n {
		p.id++
		if !p.CanSend(datagram) {
			p.t.Fatalf("could not send packet %d, flight=%d cwnd=%d", p.id, p.BytesInFlight(), p.Cwnd())
		}
		if err := p.OnPacketSent(Packet{ID: p.id, SentAt: p.now, Bytes: datagram, InFlight: true, AckEliciting: true}); err != nil {
			p.t.Fatal(err)
		}
	}
}
func (p *shortPath) ack(n int, delay time.Duration) {
	p.t.Helper()
	p.now = p.now.Add(delay)
	for range n {
		p.acked++
		if err := p.OnPacketAcked(Ack{ID: p.acked, AckedAt: p.now, RTT: shortRTT}); err != nil {
			p.t.Fatal(err)
		}
	}
}

func TestBBRv1DoesNotSkipPacingProbe(t *testing.T) {
	p := newShortPath(t, false)
	// A late wakeup cannot by itself establish the probe succeeded.
	p.send(6)
	p.ack(1, 10*shortRTT)
	if p.PacingRate() != shortBW*1.25 || p.probeBWPhase != 0 {
		t.Fatalf("underfilled probe: gain=%v phase=%d", p.PacingRate()/shortBW, p.probeBWPhase)
	}
	// 13 packets meet the probe target before the ACK, 12 do not.
	p.send(8)
	p.ack(1, shortRTT)
	if p.PacingRate() != shortBW*0.75 || p.probeBWPhase != 1 {
		t.Fatalf("drain: gain=%v phase=%d", p.PacingRate()/shortBW, p.probeBWPhase)
	}
	p.ack(2, 0)
	if p.PacingRate() != shortBW || p.probeBWPhase != 2 {
		t.Fatalf("cruise: gain=%v phase=%d", p.PacingRate()/shortBW, p.probeBWPhase)
	}
}
func TestBBRv1AppLimitedSamplesCannotErasePeak(t *testing.T) {
	p := newShortPath(t, false)
	p.SetAppLimited(true)
	for range 3 * bandwidthFilterRounds {
		p.send(1)
		p.ack(1, shortRTT)
	}
	if p.Bandwidth() != shortBW {
		t.Fatalf("app-limited path estimate=%g want %g", p.Bandwidth(), shortBW)
	}
	p.SetAppLimited(false)
	for range bandwidthFilterRounds {
		p.send(1)
		p.ack(1, shortRTT)
	}
	if p.Bandwidth() != shortBW/10 {
		t.Fatalf("sustained lower rate ignored: %g", p.Bandwidth())
	}
}
func TestBBRAggregatedACKsAllowBoundedExtraFlight(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		p := newShortPath(t, v2)
		p.send(10)
		p.ack(10, shortRTT)
		if p.Bandwidth() != shortBW || p.Cwnd() <= 2*shortBDP || p.Cwnd() > 3*shortBDP {
			t.Fatalf("v2=%v bw=%g cwnd=%d", v2, p.Bandwidth(), p.Cwnd())
		}
		// A second train a full RTT later cannot accumulate indefinitely.
		for range 20 {
			p.send(10)
			p.ack(10, shortRTT)
			if p.Cwnd() > 3*shortBDP {
				t.Fatalf("v2=%v unbounded cwnd=%d", v2, p.Cwnd())
			}
		}
		// The receiver returns to smooth ACK spacing.
		for range bandwidthFilterRounds + 1 {
			p.send(1)
			p.ack(1, shortRTT)
		}
		if p.Cwnd() > 2*shortBDP {
			t.Fatalf("v2=%v stale ACK credit: cwnd=%d", v2, p.Cwnd())
		}
	}
}

func TestBBRFeedbackLimitsAggregation(t *testing.T) {
	for _, v2 := range []bool{false, true} {
		p := newShortPath(t, v2)
		p.send(10)
		p.ack(10, shortRTT)
		p.send(3)
		// Even an underfilled v1 up phase must respect loss.
		if err := p.OnPacketLost(p.acked+1, p.now); err != nil {
			t.Fatal(err)
		}
		p.acked++
		if p.Cwnd() > 2*shortBDP || p.aggregation != (ackAggregation{}) || (!v2 && p.probeBWPhase != 1) {
			t.Fatalf("v2=%v ignored loss, phase=%d credit=%+v", v2, p.probeBWPhase, p.aggregation)
		}
		p.ack(2, shortRTT)
		p.send(10)
		p.ack(10, shortRTT)
		previous := p.PacingRate()
		p.OnECN(p.now, p.now.Add(time.Microsecond), 1, 1)
		if p.aggregation != (ackAggregation{}) || (!v2 && p.PacingRate() > previous/2) {
			t.Fatalf("v2=%v CE failed to clear ACK credit or cap pacing", v2)
		}
		if v2 {
			if p.v2.inflightLo == 0 {
				t.Fatal("missing ECN bound")
			}
			p.v2.inflightHi = 12 * datagram
			p.send(8)
			p.ack(8, shortRTT)
			if p.Cwnd() > p.v2.inflightHi || p.Cwnd() > p.v2.inflightLo {
				t.Fatalf("aggregation bypassed inflight bounds: cwnd=%d v2=%+v", p.Cwnd(), p.v2)
			}
		}
		p.OnPersistentCongestion()
		if p.aggregation != (ackAggregation{}) || p.Cwnd() != 2*datagram {
			t.Fatalf("v2=%v credit after persistent congestion", v2)
		}
	}
}

func TestBBRv2TimerAppliesCruiseHeadroom(t *testing.T) {
	p := newShortPath(t, true)
	p.v2.inflightHi = p.cwnd
	p.Tick(p.now.Add(shortRTT))
	if p.v2.phase != probeCruise || p.cwnd != 20400 {
		t.Fatalf("phase=%d cwnd=%d", p.v2.phase, p.cwnd)
	}
}
