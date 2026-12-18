package recovery

import (
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/congestion"
)

func TestAutoSelection(t *testing.T) {
	c := controller(t, "auto")
	if c.EnableAuto() == nil || c.EnableReno() == nil || c.EnableCubic() == nil ||
		c.EnableBBR(congestion.Config{}) == nil || c.EnableBBRv2(congestion.Config{}) == nil {
		t.Fatal("replaced auto policy")
	}
	for _, name := range []string{"newreno", "reno", "cubic", "bbr", "bbr2"} {
		c := controller(t, name)
		if name == "newreno" {
			send(t, c, Initial, 0, epoch, NotECT)
		}
		if c.EnableAuto() == nil {
			t.Fatal("replaced", name)
		}
	}
}

// Exercise one continuous packet-number space, including real loss detection
// and congestion accounting, under a deterministic clock.
func TestAutoChangingNetwork(t *testing.T) {
	c := controller(t, "auto")
	c.SetHandshakeConfirmed()
	c.Congestion.SlowStartThresh = c.Congestion.Window
	now := epoch
	var pn uint64
	phase := func(rounds int, rtt time.Duration, loseEvery int) {
		t.Helper()
		for i := range rounds {
			first := pn
			for n := min(64, c.SendAllowance()/1200); n > 0; n-- {
				send(t, c, Application, pn, now, NotECT)
				pn++
			}
			drop := loseEvery > 0 && i%loseEvery == 0 && pn-first >= 4
			if drop {
				first++
			}
			now = now.Add(rtt)
			lost := ack(t, c, Application, first, pn-1, now, nil)
			if (len(lost) > 0) != drop || c.BytesInFlight() != 0 || c.SendAllowance() < 2400 {
				t.Fatalf("round %d, lost %d, drop %v, congestion %+v", i, len(lost), drop, c.Congestion)
			}
			now = now.Add(time.Microsecond)
		}
	}
	check := func(name string, changes uint64) {
		t.Helper()
		if c.ActiveCongestionControl() != name || c.CongestionSwitches() != changes {
			t.Fatalf("after %d packets: got %s, policy %+v, want %s / %d", pn, c.ActiveCongestionControl(), c.auto, name, changes)
		}
	}
	const rtt = 25 * time.Millisecond
	phase(12, rtt, 0)
	phase(10, rtt, 20) // one isolated loss
	check("newreno", 0)
	phase(36, rtt, 0)
	check("newreno", 0)
	phase(40, rtt, 6)
	check("bbr", 1)
	phase(20, rtt, 0) // a brief improvement is inconclusive
	check("bbr", 1)
	phase(60, rtt, 0)
	check("newreno", 2)
	phase(30, rtt, 5) // cooldown after returning
	check("newreno", 2)
	phase(100, rtt, 6)
	check("bbr", 3)
	phase(15, 3*rtt, 6) // large sustained queue
	check("newreno", 4)
	phase(55, 3*rtt, 6)
	check("newreno", 4)
}

func TestAutoIgnoresUnrepresentativeLoss(t *testing.T) {
	for _, tc := range []string{"unconfirmed", "early", "mtu", "app-limited", "short-rtt", "queued"} {
		t.Run(tc, func(t *testing.T) {
			c := controller(t, "auto")
			if tc != "unconfirmed" {
				c.SetHandshakeConfirmed()
			}
			rtt := 25 * time.Millisecond
			if tc == "short-rtt" {
				rtt = 2 * time.Millisecond
			}
			if tc == "queued" {
				c.updateRTT(10*time.Millisecond, 0, true)
			}
			c.SetAppLimited(tc == "app-limited")
			for i := range uint64(24) {
				now := epoch.Add(time.Duration(i) * 100 * time.Millisecond)
				for j := range uint64(8) {
					p := SentPacket{Number: i*8 + j, Bytes: 1200, InFlight: true, AckEliciting: true,
						SentAt: now, MTUProbe: tc == "mtu" && j == 0, Early: tc == "early"}
					if err := c.OnPacketSent(Application, p); err != nil {
						t.Fatal(err)
					}
				}
				ack(t, c, Application, i*8+1, i*8+7, now.Add(rtt), nil)
			}
			if c.CongestionSwitches() != 0 {
				t.Fatal(c.ActiveCongestionControl(), c.auto)
			}
		})
	}
}

func TestAutoHandoffPreservesFlight(t *testing.T) {
	c := controller(t, "auto")
	c.SetHandshakeConfirmed()
	c.updateRTT(30*time.Millisecond, 0, true)
	for _, space := range []Space{Initial, Handshake, Application} {
		send(t, c, space, 0, epoch, NotECT)
	}
	for pn := uint64(1); pn <= 7; pn++ {
		send(t, c, Application, pn, epoch, NotECT)
	}
	alarmSpace, alarm := c.LossAlarm()
	pacer, rate, window := c.pacer, c.PacingRate(), c.Congestion
	c.auto.rtt.base = c.RTT.Min
	c.startAutoBBR(epoch.Add(time.Millisecond))
	if s, at := c.LossAlarm(); s != alarmSpace || at != alarm || c.pacer != pacer || c.PacingRate() != rate ||
		c.Congestion != window || !c.BBREnabled() || c.SendAllowance() != 0 || c.CanSend(1) {
		t.Fatalf("handoff changed the outstanding flight: %+v", c.Congestion)
	}
	c.DiscardPacketNumberSpace(Initial)
	ack(t, c, Handshake, 0, 0, epoch.Add(30*time.Millisecond), nil)
	lost := ack(t, c, Application, 1, 4, epoch.Add(30*time.Millisecond), nil)
	if len(lost) != 1 || c.BytesInFlight() != 3600 || c.bbr.Bandwidth() != 0 {
		t.Fatal(lost, c.Congestion, c.bbr.Bandwidth())
	}
	send(t, c, Application, 8, epoch.Add(31*time.Millisecond), NotECT)
	c.returnToNewReno(epoch.Add(32 * time.Millisecond))
	if c.BytesInFlight() != 4800 || c.PacingRate() > rate || c.CongestionSwitches() != 2 {
		t.Fatal(c.Congestion)
	}
	ack(t, c, Application, 0, 8, epoch.Add(61*time.Millisecond), nil)
	if c.BytesInFlight() != 0 || c.SendAllowance() != c.Congestion.Window {
		t.Fatal(c.Congestion)
	}
}

func TestAutoValidatedCEAndMigration(t *testing.T) {
	for _, valid := range []bool{false, true} {
		c := controller(t, "auto")
		c.SetHandshakeConfirmed()
		c.updateRTT(25*time.Millisecond, 0, true)
		send(t, c, Application, 0, epoch, ECT0)
		send(t, c, Application, 1, epoch, ECT0)
		c.auto.rtt.base = c.RTT.Min
		c.startAutoBBR(epoch.Add(time.Millisecond))
		counts := &ECNCounts{CE: 1}
		if !valid {
			counts.CE = 3
		}
		ack(t, c, Application, 0, 0, epoch.Add(25*time.Millisecond), counts)
		if valid {
			if c.BBREnabled() || c.Congestion.Window != 6000 || c.CongestionSwitches() != 2 {
				t.Fatal("CE backoff", c.Congestion, c.auto)
			}
		} else if !c.BBREnabled() || c.CongestionSwitches() != 1 {
			t.Fatal("invalid ECN changed controller", c.auto)
		}
		c.ResetPath(epoch.Add(time.Second))
		ack(t, c, Application, 1, 1, epoch.Add(2*time.Second), nil)
		if c.ActiveCongestionControl() != "newreno" || *c.auto != (autoControl{}) || c.RTT.Initialized || c.BytesInFlight() != 0 {
			t.Fatal("old path leaked into auto", c.Congestion, c.auto)
		}
	}
}

func TestAutoReorderingAndSparseFeedback(t *testing.T) {
	for _, tc := range []string{"reordered", "sparse", "underused"} {
		t.Run(tc, func(t *testing.T) {
			c := controller(t, "auto")
			c.SetHandshakeConfirmed()
			gap := 50 * time.Millisecond
			if tc == "sparse" {
				gap = 500 * time.Millisecond
			}
			for i := range uint64(30) {
				now := epoch.Add(time.Duration(i) * gap)
				if tc == "underused" {
					c.Congestion.Window = 100 * 1200
				}
				for j := range uint64(5) {
					send(t, c, Application, 5*i+j, now, NotECT)
				}
				if lost := ack(t, c, Application, 5*i+1, 5*i+4, now.Add(25*time.Millisecond), nil); len(lost) != 1 {
					t.Fatal(lost)
				}
				if tc == "reordered" {
					ack(t, c, Application, 5*i, 5*i, now.Add(26*time.Millisecond), nil)
				}
			}
			if c.CongestionSwitches() != 0 || (tc == "underused" && c.auto.lost != 0) {
				t.Fatal(c.auto)
			}
		})
	}
}

func TestAutoRelearnsRTTWithoutMigration(t *testing.T) {
	c := controller(t, "auto")
	c.SetHandshakeConfirmed()
	c.updateRTT(5*time.Millisecond, 0, true)
	for i := range uint64(160) {
		now := epoch.Add(time.Duration(i) * 50 * time.Millisecond)
		for j := range uint64(8) {
			send(t, c, Application, i*8+j, now, NotECT)
		}
		first := i * 8
		if i%5 == 0 {
			first++
		}
		// Occasional delayed ACKs should not prevent a higher floor.
		delay := 40 * time.Millisecond
		if i%4 == 2 {
			delay += 8 * time.Millisecond
		}
		ack(t, c, Application, first, i*8+7, now.Add(delay), nil)
		if i < 100 && c.BBREnabled() {
			t.Fatal("premature change on rising RTT")
		}
	}
	if !c.BBREnabled() || c.auto.rtt.base != 40*time.Millisecond || c.RTT.Min != 5*time.Millisecond {
		t.Fatal("expected independent auto baseline", c.auto, c.RTT)
	}
}

func TestAutoTimerLossAndPersistentCongestion(t *testing.T) {
	c := controller(t, "auto")
	c.SetHandshakeConfirmed()
	c.updateRTT(25*time.Millisecond, 0, true)
	// One hole below the packet threshold can only be lost by timer.
	for pn := range uint64(10) {
		send(t, c, Application, pn, epoch, NotECT)
	}
	ack(t, c, Application, 1, 1, epoch.Add(25*time.Millisecond), nil)
	at := c.LossTime(Application)
	if lost, probe := c.OnLossDetectionTimeout(Application, at); probe || len(lost) != 1 || c.auto.lost != 1 {
		t.Fatal(lost, probe, c.auto)
	}
	ack(t, c, Application, 2, 9, epoch.Add(30*time.Millisecond), nil)
	c.startAutoBBR(epoch.Add(31 * time.Millisecond))
	if !c.BBREnabled() {
		t.Fatal("failed handoff")
	}
	send(t, c, Application, 10, epoch.Add(time.Second), NotECT)
	send(t, c, Application, 11, epoch.Add(3*time.Second), NotECT)
	for i := uint64(12); i < 16; i++ {
		send(t, c, Application, i, epoch.Add(4*time.Second), NotECT)
	}
	ack(t, c, Application, 12, 15, epoch.Add(4*time.Second+25*time.Millisecond), nil)
	if c.Congestion.Window != 2400 || c.BBREnabled() || c.BytesInFlight() != 0 || c.CongestionSwitches() != 2 {
		t.Fatal(c.Congestion, c.auto)
	}
}

func TestAutoExpiresLossBeforeFirstEligibleACK(t *testing.T) {
	c := controller(t, "auto")
	c.SetHandshakeConfirmed()
	const rtt = 25 * time.Millisecond
	// Only the MTU probe arrives. It can reveal a loss but its ACK
	// should not count toward the minimum number of eligible deliveries.
	for pn := range uint64(9) {
		send(t, c, Application, pn, epoch, NotECT)
	}
	if err := c.OnPacketSent(Application, SentPacket{
		Number: 9, Bytes: 1200, SentAt: epoch, AckEliciting: true, InFlight: true, MTUProbe: true,
	}); err != nil {
		t.Fatal(err)
	}
	ack(t, c, Application, 9, 9, epoch.Add(rtt), nil)
	c.OnLossDetectionTimeout(Application, c.LossTime(Application))
	if c.auto.lost == 0 || c.auto.acked != 0 || c.BytesInFlight() != 0 {
		t.Fatalf("unexpected initial feedback: %+v, flight %d", c.auto, c.BytesInFlight())
	}
	// After a long idle period, one isolated loss must not trigger BBR.
	now, pn := epoch.Add(10*time.Second), uint64(10)
	for i := range 22 {
		first := pn
		for n := c.SendAllowance() / 1200; n > 0; n-- {
			send(t, c, Application, pn, now, NotECT)
			pn++
		}
		if i == 15 {
			first++
		}
		now = now.Add(rtt)
		ack(t, c, Application, first, pn-1, now, nil)
		now = now.Add(time.Microsecond)
	}
	if c.CongestionSwitches() != 0 {
		t.Fatal("counted stale loss evidence across an idle period")
	}
}
