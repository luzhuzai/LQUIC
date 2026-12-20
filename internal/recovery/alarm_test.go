package recovery

import (
	"fmt"
	"math/rand/v2"
	"testing"
	"time"
)

// Compare to a deliberately simple full scan with a deterministic clock.
func TestAlarmAgainstFlightScan(t *testing.T) {
	c := New(1200, 25*time.Millisecond)
	c.SetHandshakeConfirmed()
	rng := rand.New(rand.NewPCG(321, 42))
	now := time.Unix(100, 0)
	var next [3]uint64
	for step := 0; step < 30000; step++ {
		now = now.Add(time.Duration(rng.IntN(200)) * time.Microsecond)
		s := Space(rng.IntN(3))
		switch rng.IntN(15) {
		case 0, 1, 2, 3, 4:
			if next[s] > 0 {
				high := rng.Uint64N(next[s])
				low := high - rng.Uint64N(high+1)
				ranges := []Range{{Smallest: low, Largest: high}}
				if low > 2 && step%2 == 0 {
					ranges = append(ranges, Range{Smallest: 0, Largest: low - 2})
				}
				if _, _, err := c.OnAckReceived(s, ranges, 0, now); err != nil {
					t.Fatal(err)
				}
			}
		case 5:
			space, at := c.LossAlarm()
			if !at.IsZero() && !now.Before(at) {
				c.OnLossDetectionTimeout(space, now)
			}
		case 6:
			if step%47 == 0 {
				c.ResetPath(now)
			} else if step%23 == 0 {
				c.RejectEarlyData()
			}
		default:
			elicit := step%5 != 0
			if err := c.OnPacketSent(s, SentPacket{Number: next[s], SentAt: now, Bytes: 100, InFlight: elicit || step%2 == 0, AckEliciting: elicit}); err != nil {
				t.Fatal(err)
			}
			next[s]++
		}
		var alarm, pto time.Time
		var which, probe Space
		total := 0
		for i := range c.spaces {
			d := &c.spaces[i]
			var last, loss time.Time
			for j, p := range d.sent {
				if j != 0 && p.Number <= d.sent[j-1].Number {
					t.Fatal("unordered flight")
				}
				total += p.Bytes
				if p.AckEliciting && p.SentAt.After(last) {
					last = p.SentAt
				}
				if d.hasAcked && p.Number <= d.largestAcked {
					at := p.SentAt.Add(c.lossDelay())
					if loss.IsZero() || loss.After(at) {
						loss = at
					}
				}
			}
			if !loss.Equal(c.LossTime(Space(i))) {
				t.Fatalf("step %d loss mismatch", step)
			}
			if !loss.IsZero() && (alarm.IsZero() || loss.Before(alarm)) {
				alarm, which = loss, Space(i)
			}
			if !last.IsZero() {
				at := last.Add(c.PTO(Space(i), -1))
				if pto.IsZero() || at.Before(pto) {
					pto, probe = at, Space(i)
				}
			}
		}
		if alarm.IsZero() {
			alarm, which = pto, probe
		}
		if space, at := c.LossAlarm(); !at.Equal(alarm) || space != which || total != c.BytesInFlight() {
			t.Fatalf("step %d got %d %v flight=%d want %d %v flight=%d", step, space, at, c.BytesInFlight(), which, alarm, total)
		}
	}
}

func TestProbeLossKeepsWindow(t *testing.T) {
	c := New(1200, 0)
	c.SetHandshakeConfirmed()
	now := time.Unix(1, 0)
	for i := uint64(0); i < 4; i++ {
		if err := c.OnPacketSent(Application, SentPacket{Number: i, SentAt: now, Bytes: 1400, InFlight: true, AckEliciting: true, MTUProbe: i == 0}); err != nil {
			t.Fatal(err)
		}
	}
	_, lost, err := c.OnAckReceived(Application, []Range{{Smallest: 1, Largest: 3}}, 0, now.Add(time.Millisecond))
	if err != nil || len(lost) != 1 || !lost[0].MTUProbe || c.BytesInFlight() != 0 || c.Congestion.Window < 12000 {
		t.Fatal(lost, c.Congestion, err)
	}
}

func BenchmarkLossAlarm(b *testing.B) {
	for _, n := range []int{10, 100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			c := New(1200, time.Millisecond)
			c.SetHandshakeConfirmed()
			now := time.Now()
			for i := 0; i < n; i++ {
				_ = c.OnPacketSent(Application, SentPacket{Number: uint64(i), SentAt: now, Bytes: 1200, InFlight: true, AckEliciting: true})
			}
			b.ReportAllocs()
			for b.Loop() {
				c.LossAlarm()
			}
		})
	}
}

func TestAppLimitedUsesSendTime(t *testing.T) {
	c := New(1200, 25*time.Millisecond)
	now := time.Unix(100, 0)
	initial := c.Congestion.Window
	for i := range 2 {
		c.SetAppLimited(i == 0)
		pn := uint64(i * 5)
		send(t, c, Application, pn, now, NotECT)
		// Reach half the window without giving the other four packets
		// growth credit. A mixed ACK must honor each packet's snapshot.
		c.SetAppLimited(true)
		for j := uint64(1); j < 5; j++ {
			send(t, c, Application, pn+j, now, NotECT)
		}
		c.SetAppLimited(i != 0)
		now = now.Add(time.Millisecond)
		ack(t, c, Application, pn, pn+4, now, nil)
		if c.Congestion.Window != initial+1200*i {
			t.Fatal("ACK used current application state", i, c.Congestion.Window)
		}
	}
}

func TestNewRenoUnderusedFlight(t *testing.T) {
	c := controller(t, "newreno")
	initial := c.Congestion.Window
	for i := range uint64(4) {
		send(t, c, Application, i, epoch, NotECT)
	}
	ack(t, c, Application, 0, 3, epoch.Add(40*time.Microsecond), nil)
	if c.Congestion.Window != initial {
		t.Fatalf("underused flight grew cwnd from %d to %d", initial, c.Congestion.Window)
	}
}

func TestPacedFlightCanGrow(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic"} {
		c := controller(t, name)
		initial := c.Congestion.Window
		send(t, c, Application, 0, epoch, NotECT)
		c.nextPacingTime = epoch.Add(time.Millisecond)
		ack(t, c, Application, 0, 0, epoch.Add(40*time.Microsecond), nil)
		if c.Congestion.Window != initial+1200 {
			t.Errorf("%s paced flight cwnd %d, want %d", name, c.Congestion.Window, initial+1200)
		}
	}
}
