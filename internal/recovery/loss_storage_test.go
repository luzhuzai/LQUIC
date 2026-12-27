package recovery

import (
	"testing"
	"time"
)

// Number 127 survives the packet threshold. Number 128 has an older
// timestamp and crosses the time threshold. Neither the surviving hole
// nor the untouched suffix can alias the loss list returned to the caller.
func TestPackedLossWithYoungerHole(t *testing.T) {
	c := New(1200, 0)
	for pn := range uint64(132) {
		when := epoch.Add(3 * time.Millisecond)
		switch pn {
		case 128:
			when = epoch
		case 129:
			when = epoch.Add(2 * time.Millisecond)
		}
		send(t, c, Application, pn, when, NotECT)
	}
	var scratch []SentPacket
	acked, lost, err := c.TakeAcknowledged(&scratch, Application, []Range{{Smallest: 129, Largest: 129}}, 0, nil, epoch.Add(4*time.Millisecond))
	if err != nil || len(acked) != 1 || acked[0].Number != 129 || len(lost) != 128 || cap(lost) != len(lost) {
		t.Fatal(err, len(acked), len(lost), cap(lost))
	}
	clear(acked)
	d := &c.spaces[Application]
	if len(d.sent) != 3 || c.BytesInFlight() != 3*1200 || !d.lossPending || d.earliestLoss != epoch.Add(3*time.Millisecond) {
		t.Fatal("incorrect flight or pending loss time")
	}
	for i, pn := range []uint64{127, 130, 131} {
		if d.sent[i].Number != pn || d.sent[i].Frames.Values()[0] != pn {
			t.Fatal("lost surviving frame", pn)
		}
	}
	for pn := uint64(132); pn < 300; pn++ {
		send(t, c, Application, pn, epoch.Add(5*time.Millisecond), NotECT)
	}
	for i, p := range lost {
		want := uint64(i)
		if i == 127 {
			want = 128
		}
		if p.Number != want || len(p.Frames.Values()) != 1 || p.Frames.Values()[0] != want {
			t.Fatal("overwritten loss", i)
		}
	}
}

func TestRewriteDropsEmptyCarrierButRetainsAccounting(t *testing.T) {
	c := New(1200, 0)
	for i := range uint64(3) {
		send(t, c, Application, i, epoch, NotECT)
	}
	c.RewriteFrames(Application, func(v any) any {
		if v == uint64(0) {
			return nil
		}
		return v
	})
	d := &c.spaces[Application]
	if d.sent[0].Frames.Values() != nil || d.sent[0].Retransmittable {
		t.Fatal("superseded carrier still reachable")
	}
	p, ok := c.ProbePacket(Application)
	if !ok || p.Number != 1 || c.BytesInFlight() != 3600 {
		t.Fatal("expected oldest remaining probe and unchanged flight")
	}
	acked, lost, err := c.OnAckReceived(Application, []Range{{Largest: 2}}, 0, epoch.Add(time.Millisecond))
	if err != nil || len(lost) != 0 || len(acked) != 3 || c.BytesInFlight() != 0 {
		t.Fatal(err, len(lost), len(acked), c.BytesInFlight())
	}
}
