package recovery

import (
	"testing"
	"time"
)

func TestFlightPrefixReclamation(t *testing.T) {
	for remaining := 0; remaining <= 16; remaining++ {
		c := New(1200, 0)
		d := &c.spaces[Application]
		sendPacket := func(n uint64) {
			t.Helper()
			p := SentPacket{Number: n, SentAt: epoch, Bytes: 1200, AckEliciting: true, InFlight: true, Retransmittable: true, Frames: []any{n}}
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
				if p.Frames != nil || !p.SentAt.IsZero() {
					t.Fatal("stale reference", remaining, i)
				}
				continue
			}
			want := uint64(16 - remaining + i)
			if p.Number != want || len(p.Frames) != 1 || p.Frames[0] != want {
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
