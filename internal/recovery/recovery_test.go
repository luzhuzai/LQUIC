package recovery

import (
	"errors"
	"math"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/congestion"
)

var epoch = time.Unix(1_700_000_000, 0)

func TestAckAcrossContiguousSentHistory(t *testing.T) {
	c := New(1200, 0)
	for pn := uint64(10); pn <= 21; pn++ {
		send(t, c, Application, pn, epoch, NotECT)
	}
	now := epoch.Add(time.Millisecond)
	bad := []Range{{Smallest: 20, Largest: 21}, {Smallest: 15, Largest: 17}, {Smallest: 9, Largest: 11}}
	if _, _, err := c.OnAckReceived(Application, bad, 0, now); !errors.Is(err, ErrAckForUnsentPacket) || c.BytesInFlight() != 12*1200 {
		t.Fatalf("lowest range must be checked before delivery: %v, flight %d", err, c.BytesInFlight())
	}
	ack(t, c, Application, 10, 18, now, nil)
	for i, ranges := range [][]Range{{{Smallest: 19, Largest: 20}, {Smallest: 15, Largest: 17}, {Smallest: 10, Largest: 11}}, {{Smallest: 10, Largest: 11}, {Smallest: 15, Largest: 17}, {Smallest: 19, Largest: 21}}} {
		delivered, lost, err := c.OnAckReceived(Application, ranges, 0, now)
		if err != nil || len(lost) != 0 || len(delivered) != 2-i || delivered[len(delivered)-1].Number != uint64(20+i) {
			t.Fatalf("ack %v: delivered %v, lost %v, err %v", ranges, delivered, lost, err)
		}
	}
	if c.BytesInFlight() != 0 {
		t.Fatal(c.BytesInFlight())
	}
}

func controller(t *testing.T, name string) *Controller {
	t.Helper()
	c := New(1200, 25*time.Millisecond)
	var err error
	switch name {
	case "bbr":
		err = c.EnableBBR(congestion.Config{})
	case "bbr2":
		err = c.EnableBBRv2(congestion.Config{})
	case "auto":
		err = c.EnableAuto()
	case "cubic":
		err = c.EnableCubic()
	case "reno":
		err = c.EnableReno()
	case "newreno":
	default:
		t.Fatal(name)
	}
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func send(t *testing.T, c *Controller, s Space, pn uint64, at time.Time, mark ECNMark) {
	t.Helper()
	if err := c.OnPacketSent(s, SentPacket{
		Number: pn, Bytes: 1200, InFlight: true, AckEliciting: true,
		SentAt: at, Retransmittable: true, Frames: OneFrame(pn), ECN: mark,
	}); err != nil {
		t.Fatal(err)
	}
}

func ack(t *testing.T, c *Controller, s Space, lo, hi uint64, at time.Time, ecn *ECNCounts) []SentPacket {
	t.Helper()
	_, lost, err := c.OnAckReceivedWithECN(s, []Range{{Smallest: lo, Largest: hi}}, 0, ecn, at)
	if err != nil {
		t.Fatal(err)
	}
	return lost
}

func TestRTTUsesLargestNewlyAcknowledgedPacket(t *testing.T) {
	c := New(1200, 0)
	send(t, c, Application, 0, epoch, NotECT)
	send(t, c, Application, 1, epoch.Add(3*time.Millisecond), NotECT)
	if err := c.OnPacketSent(Application, SentPacket{Number: 2, SentAt: epoch.Add(6 * time.Millisecond), Bytes: 30}); err != nil {
		t.Fatal(err)
	}
	ack(t, c, Application, 1, 2, epoch.Add(106*time.Millisecond), nil)
	if c.RTT.Latest != 100*time.Millisecond {
		t.Fatalf("ACK-only largest RTT = %v", c.RTT.Latest)
	}
	ack(t, c, Application, 0, 2, epoch.Add(109*time.Millisecond), nil)
	if c.RTT.Latest != 100*time.Millisecond {
		t.Fatal("resampled already acknowledged largest packet")
	}
	c.updateRTT(150*time.Millisecond, 50*time.Millisecond, true)
	if c.RTT.Smoothed != 100*time.Millisecond {
		t.Fatalf("pre-confirmation adjustment = %v", c.RTT.Smoothed)
	}
	c.SetHandshakeConfirmed()
	c.SetMaxAckDelay(10 * time.Millisecond)
	c.updateRTT(150*time.Millisecond, 50*time.Millisecond, true)
	if c.RTT.Smoothed != 105*time.Millisecond {
		t.Fatal(c.RTT)
	}
}

func TestRejectUnsentAckWithoutMutation(t *testing.T) {
	c := New(1200, 0)
	send(t, c, Initial, 0, epoch, NotECT)
	send(t, c, Initial, 2, epoch, NotECT)
	for _, rs := range [][]Range{{{Smallest: 0, Largest: 2}}, {{Smallest: 3, Largest: 3}}, {{Smallest: 0, Largest: 0}, {Smallest: 1, Largest: 1}}} {
		_, _, err := c.OnAckReceived(Initial, rs, 0, epoch.Add(time.Second))
		if !errors.Is(err, ErrAckForUnsentPacket) && !errors.Is(err, ErrInvalidAck) {
			t.Fatal(err)
		}
		if c.BytesInFlight() != 2400 || c.RTT.Initialized {
			t.Fatal("rejected ACK changed recovery state")
		}
	}
}

func TestPersistentCongestionAndCrossSpaceDelivery(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic", "bbr", "bbr2", "auto"} {
		t.Run(name, func(t *testing.T) {
			for _, interrupt := range []bool{false, true} {
				c := controller(t, name)
				c.updateRTT(10*time.Millisecond, 0, false)
				send(t, c, Handshake, 0, epoch, NotECT)
				if interrupt {
					send(t, c, Application, 0, epoch.Add(time.Second), NotECT)
					ack(t, c, Application, 0, 0, epoch.Add(time.Second+10*time.Millisecond), nil)
				}
				send(t, c, Handshake, 1, epoch.Add(2*time.Second), NotECT)
				// Enough flight for CUBIC to reduce without hitting the floor.
				for i := uint64(2); i <= 9; i++ {
					send(t, c, Handshake, i, epoch.Add(3*time.Second), NotECT)
				}
				lost := ack(t, c, Handshake, 2, 9, epoch.Add(3*time.Second+10*time.Millisecond), nil)
				if len(lost) != 2 || c.BytesInFlight() != 0 {
					t.Fatalf("loss=%+v flight=%d", lost, c.BytesInFlight())
				}
				if (c.Congestion.Window == 2400) == interrupt {
					t.Fatalf("interrupt=%v cwnd=%d", interrupt, c.Congestion.Window)
				}
			}
		})
	}
}

func TestECNValidationAndResponse(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic", "bbr", "bbr2", "auto"} {
		t.Run(name, func(t *testing.T) {
			c := controller(t, name)
			for i := uint64(0); i < 10; i++ {
				send(t, c, Application, i, epoch, ECT0)
			}
			ack(t, c, Application, 1, 1, epoch.Add(10*time.Millisecond), &ECNCounts{CE: 1})
			if !c.ECNEnabled() || c.Congestion.Window >= 12000 {
				t.Fatalf("CE response: %+v enabled=%v", c.Congestion, c.ECNEnabled())
			}
			ack(t, c, Application, 0, 0, epoch.Add(11*time.Millisecond), &ECNCounts{})
			if !c.ECNEnabled() {
				t.Fatal("reordering disabled ECN")
			}
			ack(t, c, Application, 2, 2, epoch.Add(12*time.Millisecond), &ECNCounts{ECT1: 1, CE: 1})
			if c.ECNEnabled() {
				t.Fatal("ECT(1) was never sent")
			}
		})
	}
	for _, ecn := range []*ECNCounts{nil, {}, {CE: 2}, {ECT0: 2}} {
		c := New(1200, 0)
		send(t, c, Handshake, 0, epoch, ECT0)
		ack(t, c, Handshake, 0, 0, epoch.Add(time.Second), ecn)
		if c.ECNEnabled() {
			t.Fatalf("accepted invalid counts %+v", ecn)
		}
		if c.Congestion.Window < 12000 {
			t.Fatal("invalid CE decreased cwnd")
		}
	}
}

func TestDiscardAndMigration(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic", "bbr", "bbr2", "auto"} {
		t.Run(name, func(t *testing.T) {
			c := controller(t, name)
			send(t, c, Initial, 0, epoch, NotECT)
			send(t, c, Handshake, 0, epoch, NotECT)
			send(t, c, Application, 0, epoch, NotECT)
			c.OnPTO(Initial)
			c.DiscardPacketNumberSpace(Initial)
			if c.BytesInFlight() != 2400 || c.PTOCount() != 0 || !c.PTODeadline(Initial).IsZero() {
				t.Fatal(c.Congestion)
			}
			events := c.ResetPath(epoch.Add(time.Second))
			if len(events) != 2 || events[0].Space != Handshake || events[1].Space != Application {
				t.Fatal(events)
			}
			if c.RTT.Initialized || c.BytesInFlight() != 0 || c.Congestion.Window != 12000 || !c.PacingReady(epoch) {
				t.Fatal("old path state carried over")
			}
			ack(t, c, Application, 0, 0, epoch.Add(time.Second), nil)
			if c.RTT.Initialized || c.Congestion.Window != 12000 {
				t.Fatal("old path ACK updated new path")
			}
			send(t, c, Application, 1, epoch.Add(2*time.Second), NotECT)
			ack(t, c, Application, 1, 1, epoch.Add(3*time.Second), nil)
			if c.RTT.Min != time.Second || c.BytesInFlight() != 0 {
				t.Fatal(c.RTT)
			}
		})
	}
}

func TestPTOEarliestSpaceAndAddressValidation(t *testing.T) {
	c := New(1200, 25*time.Millisecond)
	c.SetClientRole(true)
	send(t, c, Initial, 0, epoch, NotECT)
	send(t, c, Handshake, 0, epoch.Add(50*time.Millisecond), NotECT)
	now := epoch.Add(3 * time.Second)
	for _, s := range []Space{Handshake, Initial, Handshake, Application} {
		_, probe := c.OnLossDetectionTimeout(s, now)
		if probe != (s == Initial) {
			t.Fatalf("probe=%v space=%d", probe, s)
		}
	}
	if c.PTOCount() != 1 || c.BytesInFlight() != 2400 {
		t.Fatal("PTO charged flight as loss or backed off twice")
	}
	ack(t, c, Initial, 0, 0, now, nil)
	if c.PTOCount() != 1 {
		t.Fatal("client reset PTO too early")
	}
	ack(t, c, Handshake, 0, 0, now, nil)
	if c.PTOCount() != 0 || !c.PTODeadline(Initial).IsZero() {
		t.Fatal("client didn't stop probing after successful validation")
	}
	c = New(1200, 0)
	c.SetClientRole(true)
	send(t, c, Initial, 0, epoch, NotECT)
	ack(t, c, Initial, 0, 0, epoch.Add(time.Millisecond), nil)
	if c.PTODeadline(Initial).IsZero() {
		t.Fatal("initial ACK cannot end validation probes")
	}
}

func TestHistoryBoundedAndLateAckBreaksLossRun(t *testing.T) {
	c := New(1200, 0)
	c.updateRTT(time.Millisecond, 0, false)
	for i := uint64(0); i < 2*historyLimit+7; i++ {
		if err := c.OnPacketSent(Application, SentPacket{Number: i, SentAt: epoch.Add(time.Duration(i) * time.Millisecond), Bytes: 30}); err != nil {
			t.Fatal(err)
		}
	}
	if c.history == nil || len(c.history)*32 != historyLimit || len(c.spaces[Application].auxiliary) > maxAuxiliary {
		t.Fatal("unbounded ACK-only history")
	}
	const start = 2*historyLimit + 7
	for i := uint64(0); i < 4; i++ {
		send(t, c, Application, start+i, epoch.Add(15*time.Second+time.Duration(i)*time.Millisecond), NotECT)
	}
	ack(t, c, Application, start+3, start+3, epoch.Add(15*time.Second+13*time.Millisecond), nil)
	ack(t, c, Application, start+1, start+1, epoch.Add(15*time.Second+14*time.Millisecond), nil)
	if c.history.get(c.historySeq-2) != historyDelivered {
		t.Fatal("spurious loss still counts toward persistent congestion")
	}
}

func TestPacingAndECNProbeBudget(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic", "bbr", "bbr2", "auto"} {
		t.Run(name, func(t *testing.T) {
			c := controller(t, name)
			for i := 0; i < 10; i++ {
				if !c.ECNEnabled() {
					t.Fatal("ended path trial early")
				}
				send(t, c, Application, uint64(i), epoch, ECT0)
			}
			if c.ECNEnabled() {
				t.Fatal("continued to mark packets before path validation")
			}
			if c.PacingReady(epoch) || !c.PacingReady(c.NextSendTime()) || !c.NextSendTime().After(epoch) {
				t.Fatal("unbounded burst")
			}
			ack(t, c, Application, 0, 9, epoch.Add(100*time.Millisecond), &ECNCounts{ECT0: 10})
			if !c.ECNEnabled() {
				t.Fatal("did not resume marking after validation")
			}
			if c.PacingRate() <= 0 {
				t.Fatal("invalid pacing rate")
			}
			c.ResetPath(epoch.Add(time.Second))
			if !c.ECNEnabled() || !c.NextSendTime().IsZero() {
				t.Fatal("did not reset sender on new path")
			}
		})
	}
}

func TestProbeAndRejectedEarlyData(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic", "bbr", "bbr2", "auto"} {
		t.Run(name, func(t *testing.T) {
			c := controller(t, name)
			send(t, c, Initial, 0, epoch, NotECT)
			send(t, c, Application, 0, epoch, NotECT)
			send(t, c, Application, 1, epoch, NotECT)
			p, ok := c.ProbePacket(Application)
			if !ok || p.Number != 0 || len(p.Frames.Values()) != 1 || c.BytesInFlight() != 3600 {
				t.Fatal(p, ok, c.BytesInFlight())
			}
			c.RejectEarlyData()
			if _, ok := c.ProbePacket(Application); ok || c.BytesInFlight() != 1200 || c.Congestion.Window != 12000 {
				t.Fatal("0-RTT rejection changed congestion state")
			}
			if err := c.OnPacketSent(Application, p); !errors.Is(err, ErrInvalidSentPacket) {
				t.Fatalf("reused 0-RTT packet number: %v", err)
			}
			send(t, c, Application, 2, epoch.Add(time.Second), NotECT)
			ack(t, c, Application, 2, 2, epoch.Add(time.Second+time.Millisecond), nil)
			if c.BytesInFlight() != 1200 {
				t.Fatal("old 0-RTT flight remains")
			}
		})
	}
}

func TestLossAlarmPreemptsPTO(t *testing.T) {
	c := New(1200, 0)
	c.SetHandshakeConfirmed()
	send(t, c, Initial, 0, epoch, NotECT)
	send(t, c, Application, 0, epoch.Add(time.Second), NotECT)
	send(t, c, Application, 1, epoch.Add(time.Second), NotECT)
	now := epoch.Add(time.Second + 100*time.Millisecond)
	ack(t, c, Application, 1, 1, now, nil)
	if _, probe := c.OnLossDetectionTimeout(Initial, now); probe {
		t.Fatal("PTO took precedence over loss alarm")
	}
	alarm := c.LossTime(Application)
	if want := epoch.Add(time.Second + 112500*time.Microsecond); !alarm.Equal(want) {
		t.Fatalf("alarm=%s want=%s", alarm, want)
	}
	lost, probe := c.OnLossDetectionTimeout(Application, alarm)
	if probe || len(lost) != 1 || lost[0].Number != 0 {
		t.Fatal(probe, lost)
	}
}

func TestWindowPacingUsesMeasuredRTT(t *testing.T) {
	for _, name := range []string{"newreno", "reno", "cubic"} {
		t.Run(name, func(t *testing.T) {
			for _, rtt := range []time.Duration{0, time.Nanosecond, 40 * time.Microsecond, time.Millisecond, 25 * time.Millisecond, math.MaxInt64} {
				c := controller(t, name)
				if rate := c.PacingRate(); rate != 1.25*12000/(333*time.Millisecond).Seconds() {
					t.Fatalf("initial pacing rate %g", rate)
				}
				c.updateRTT(rtt, 0, false)
				want := rtt
				if want == 0 {
					want = time.Millisecond
				}
				if rate := c.PacingRate(); rate != 1.25*12000/want.Seconds() {
					t.Fatalf("RTT %v: pacing rate %g", rtt, rate)
				}

				// Drain the burst at a single instant. Even an interval shorter
				// than a nanosecond must not permit another packet immediately.
				for pn := range uint64(10) {
					send(t, c, Application, pn, epoch, NotECT)
				}
				next := c.NextSendTime()
				if c.PacingReady(epoch) || !c.PacingReady(next) || !next.After(epoch) {
					t.Fatalf("RTT %v: unbounded burst, deadline %v", rtt, next)
				}
				if c.CanSend(1) {
					t.Fatalf("RTT %v: exhausted cwnd permits another byte", rtt)
				}
				if rtt == time.Nanosecond && next.Sub(epoch) != time.Nanosecond {
					t.Fatalf("sub-nanosecond budget rounded to %v", next.Sub(epoch))
				}
				if rtt == 40*time.Microsecond && !c.PacingReady(epoch.Add(rtt)) {
					t.Fatal("pacer still blocked after one measured RTT")
				}
			}
		})
	}
}

func TestCubicDoesNotGrowOnAnIdleFlight(t *testing.T) {
	for _, packets := range []uint64{1, 5} {
		c := controller(t, "cubic")
		initial := c.Congestion.Window
		// Below half a window, the independent flight guard applies. At
		// exactly half, only the send-time application limit suppresses growth.
		c.SetAppLimited(packets == 5)
		for pn := range packets {
			send(t, c, Application, pn, epoch, NotECT)
		}
		c.SetAppLimited(false)
		ack(t, c, Application, 0, packets-1, epoch.Add(40*time.Microsecond), nil)
		if c.Congestion.Window != initial {
			t.Fatalf("cwnd grew for %d idle packets", packets)
		}
	}
}

func TestRenoBackoffAndRecovery(t *testing.T) {
	for name, want := range map[string]int{"newreno": 6004, "reno": 8406} {
		t.Run(name, func(t *testing.T) {
			c := controller(t, name)
			c.Congestion.Window = 12009
			c.avoidanceRemainder = 1
			c.onCongestionEvent(epoch, epoch.Add(time.Millisecond), 12000)
			if c.Congestion.Window != want || c.Congestion.SlowStartThresh != want || c.avoidanceRemainder != 0 {
				t.Fatalf("first reduction: %+v, remainder %d", c.Congestion, c.avoidanceRemainder)
			}
			c.onCongestionEvent(epoch, epoch.Add(2*time.Millisecond), 9000)
			if c.Congestion.Window != want {
				t.Fatal("reduced twice for the same flight")
			}
			c.Congestion.Window = 2500
			c.onCongestionEvent(epoch.Add(3*time.Millisecond), epoch.Add(4*time.Millisecond), 2400)
			if c.Congestion.Window != 2400 {
				t.Fatal("violated the two-segment minimum", c.Congestion)
			}
		})
	}
}

func TestRenoFractionalGrowth(t *testing.T) {
	for _, name := range []string{"newreno", "reno"} {
		c := controller(t, name)
		c.Congestion.SlowStartThresh = 12000
		ack := []SentPacket{{InFlight: true, SentAt: epoch, Bytes: 1}}
		for i := 0; i < 10; i++ {
			c.onCongestionAck(ack, epoch.Add(time.Millisecond), 12000)
		}
		if c.Congestion.Window != 12001 || c.avoidanceRemainder != 0 {
			t.Fatal(name, c.Congestion.Window, c.avoidanceRemainder)
		}
		ack[0].Bytes = 1200
		c.onCongestionAck(ack, epoch.Add(time.Millisecond), 12000)
		if c.Congestion.Window <= 12001 || c.Congestion.Window > 12121 {
			t.Fatal(name, "expected gradual increase", c.Congestion.Window)
		}
		// Use a product too large for one machine word.
		c.Congestion.Window = math.MaxInt
		c.Congestion.MSS = math.MaxInt / 10
		ack[0].Bytes = math.MaxInt / 10
		c.onCongestionAck(ack, epoch.Add(time.Millisecond), math.MaxInt)
		if c.Congestion.Window != math.MaxInt {
			t.Fatal(name, "overflow", c.Congestion.Window)
		}
	}
}

func TestRenoControllerSelection(t *testing.T) {
	c := controller(t, "reno")
	if c.EnableReno() == nil || c.EnableCubic() == nil || c.EnableBBR(congestion.Config{}) == nil || c.EnableBBRv2(congestion.Config{}) == nil {
		t.Fatal("allowed controller replacement")
	}
	for _, name := range []string{"newreno", "cubic", "bbr", "bbr2"} {
		c = controller(t, name)
		if name == "newreno" {
			send(t, c, Initial, 0, epoch, NotECT)
		}
		if c.EnableReno() == nil {
			t.Fatal(name, "allowed late selection")
		}
	}
}
