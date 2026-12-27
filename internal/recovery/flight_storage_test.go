package recovery

import (
	"runtime"
	"testing"
	"time"
	"weak"
)

func TestFlightPrefixReclamation(t *testing.T) {
	for remaining := 0; remaining <= 16; remaining++ {
		c := New(1200, 0)
		d := &c.spaces[Application]
		sendPacket := func(n uint64) {
			t.Helper()
			p := SentPacket{Number: n, SentAt: epoch, Bytes: 1200, AckEliciting: true, InFlight: true, Retransmittable: true, Frames: OneFrame(n)}
			if err := c.OnPacketSent(Application, p); err != nil {
				t.Fatal(err)
			}
		}
		for i := range uint64(16) {
			sendPacket(i)
		}
		storage := d.storage[:cap(d.storage)]
		if remaining < 16 {
			acked, lost, err := c.OnAckReceived(Application, []Range{{Smallest: 0, Largest: uint64(15 - remaining)}}, 0, epoch.Add(time.Millisecond))
			if err != nil || len(lost) != 0 || len(acked) != 16-remaining {
				t.Fatal(remaining, len(acked), len(lost), err)
			}
		}
		sendPacket(16)
		now := d.storage[:cap(d.storage)]
		if reused := &storage[0] == &now[0]; reused != (remaining <= 12) {
			t.Fatal("unexpected growth", remaining, len(now))
		}
		if len(d.sent) != remaining+1 || c.BytesInFlight() != (remaining+1)*1200 {
			t.Fatal("incorrect flight", remaining)
		}
		for i, p := range now {
			if i > remaining {
				if p.Frames.Values() != nil || !p.SentAt.IsZero() {
					t.Fatal("stale reference", remaining, i)
				}
				continue
			}
			want := uint64(16 - remaining + i)
			if p.Number != want || len(p.Frames.Values()) != 1 || p.Frames.Values()[0] != want {
				t.Fatal("changed order", remaining, i, p)
			}
		}
	}
}

func TestFlightAtHalfCapacityKeepsStorage(t *testing.T) {
	c := New(1200, 0)
	d := &c.spaces[Application]
	var base *SentPacket
	for round := range uint64(128) {
		for i := range uint64(8) {
			p := SentPacket{Number: round*8 + i, SentAt: epoch, Bytes: 100, AckEliciting: true, InFlight: true}
			if err := c.OnPacketSent(Application, p); err != nil {
				t.Fatal(err)
			}
		}
		if round == 0 {
			base = &d.sent[0]
			continue
		}
		if base != &d.sent[0] {
			t.Fatalf("allocated a new history at round %d", round)
		}
		acked, lost, err := c.OnAckReceived(Application, []Range{{Smallest: (round - 1) * 8, Largest: round*8 - 1}}, 0, epoch.Add(time.Millisecond))
		if err != nil || len(lost) != 0 || len(acked) != 8 {
			t.Fatal(round, len(acked), len(lost), err)
		}
	}
}

func TestIdleFlightStorageBound(t *testing.T) {
	for _, n := range []uint64{maxIdleFlight, maxIdleFlight + 1, 2048} {
		c := New(1200, 0)
		d := &c.spaces[Application]
		for pn := range n {
			send(t, c, Application, pn, epoch, NotECT)
		}
		var scratch []SentPacket
		// A partial ACK must not disturb the surviving tail.
		acked, lost, err := c.TakeAcknowledged(&scratch, Application, []Range{{Largest: n - 2}}, 0, nil, epoch.Add(time.Millisecond))
		if err != nil || len(lost) != 0 || len(acked) != int(n-1) || len(d.sent) != 1 || cap(d.storage) < int(n) {
			t.Fatal(n, err, "partial ACK")
		}
		clear(acked)
		acked, lost, err = c.TakeAcknowledged(&scratch, Application, []Range{{Smallest: n - 1, Largest: n - 1}}, 0, nil, epoch.Add(2*time.Millisecond))
		if err != nil || len(acked) != 1 || len(lost) != 0 || c.BytesInFlight() != 0 || len(d.sent) != 0 {
			t.Fatal(n, err, "final ACK")
		}
		if n > maxIdleFlight {
			if d.storage != nil || d.sent != nil {
				t.Fatal(n, "oversized flight retained")
			}
		} else if cap(d.storage) != int(n) {
			t.Fatal(n, "normal flight lost its storage")
		}
		if acked[0].Number != n-1 || acked[0].Frames.Values()[0] != n-1 {
			t.Fatal("borrowed prefix changed")
		}
		clear(acked)
		send(t, c, Application, n, epoch.Add(3*time.Millisecond), NotECT)
		if len(d.sent) != 1 || d.sent[0].Number != n || c.BytesInFlight() != 1200 {
			t.Fatal(n, "could not resume sending")
		}
	}
}

func TestLossCanReuseLargeFlight(t *testing.T) {
	c := New(1200, 0)
	d := &c.spaces[Application]
	const n = maxIdleFlight + 2
	for pn := range uint64(n - 1) {
		send(t, c, Application, pn, epoch, NotECT)
	}
	send(t, c, Application, n-1, epoch.Add(9*time.Millisecond), NotECT)
	before := cap(d.storage)
	_, lost, err := c.OnAckReceived(Application, []Range{{Smallest: n - 1, Largest: n - 1}}, 0, epoch.Add(10*time.Millisecond))
	if err != nil || len(lost) != n-1 || len(d.sent) != 0 || cap(d.storage) != before {
		t.Fatal(err, len(lost), cap(d.storage))
	}
}

// Hold the empty header live to exercise a cache hit deterministically.
// A missing hint follows the same path as the first packet on a connection.
func TestLargeFlightReuse(t *testing.T) {
	c := New(1200, 0)
	buf := make([]SentPacket, 0, maxIdleFlight+1)
	c.idleFlight = weak.Make(&buf)
	send(t, c, Handshake, 0, epoch, NotECT)
	if cap(c.spaces[Handshake].storage) >= cap(buf) {
		t.Fatal("handshake took application storage")
	}
	send(t, c, Application, 0, epoch, NotECT)
	if &c.spaces[Application].sent[0] != &buf[:1][0] || c.idleFlight.Value() != nil {
		t.Fatal("application did not consume its storage hint")
	}
	runtime.KeepAlive(&buf)
}
