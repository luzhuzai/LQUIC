package recovery

import (
	"math/rand"
	"testing"
	"time"
)

// Verify the in-place partition against independent per-number membership.
// Gaps in the send list model previously acknowledged and ACK-only packets.
func TestAcknowledgedRuns(t *testing.T) {
	rng := rand.New(rand.NewSource(824))
	const span = 650
	for trial := range 128 {
		var selected [span]bool
		var ranges []Range
		for i := rng.Intn(span); i >= 0; i-- {
			if rng.Intn(3) == 0 && len(ranges) != 0 {
				continue
			}
			selected[i] = true
			if n := len(ranges); n > 0 && ranges[n-1].Smallest == uint64(i+1) {
				ranges[n-1].Smallest = uint64(i)
			} else {
				ranges = append(ranges, Range{Smallest: uint64(i), Largest: uint64(i)})
			}
		}
		var d detector
		var wantAcked, wantKept []int
		var last time.Time
		for i, in := range selected {
			if rng.Intn(4) == 0 {
				continue
			}
			p := SentPacket{Number: uint64(i), Frames: OneFrame(i), SentAt: epoch.Add(time.Duration(i)), AckEliciting: true}
			d.latest, d.latestPN = p.SentAt, p.Number
			d.sent = append(d.sent, p)
			if in {
				wantAcked = append(wantAcked, i)
			} else {
				wantKept = append(wantKept, i)
				last = p.SentAt
			}
		}
		storage := d.sent
		scratch := make([]SentPacket, 0, rng.Intn(128))
		acked := d.removeAcknowledged(scratch, ranges)
		check := func(got []SentPacket, want []int) {
			t.Helper()
			if len(got) != len(want) {
				t.Fatalf("trial %d: got %d packets, want %d", trial, len(got), len(want))
			}
			for i, p := range got {
				if p.Number != uint64(want[i]) || len(p.Frames.Values()) != 1 || p.Frames.Values()[0] != want[i] {
					t.Fatalf("trial %d: slot %d changed: got %v want %d", trial, i, p, want[i])
				}
			}
		}
		check(acked, wantAcked)
		check(d.sent, wantKept)
		if d.latest != last {
			t.Fatalf("trial %d: latest send time changed", trial)
		}
		for i, p := range storage[:len(acked)] {
			if p.Frames.Values() != nil || !p.SentAt.IsZero() {
				t.Fatalf("trial %d: consumed slot %d retained metadata", trial, i)
			}
		}
	}
}

func TestCumulativeAckScratchCapacity(t *testing.T) {
	var scratch []SentPacket
	for n := 1; n <= MaxAckScratch; n++ {
		d := detector{sent: make([]SentPacket, n)}
		for i := range d.sent {
			d.sent[i].Number = uint64(i)
		}
		scratch = d.removeAcknowledged(scratch[:0], []Range{{Largest: uint64(n - 1)}})
		if len(scratch) != n || cap(scratch) > MaxAckScratch || len(d.sent) != 0 {
			t.Fatalf("flight %d got len %d cap %d retained %d", n, len(scratch), cap(scratch), len(d.sent))
		}
	}
}

// A short ACK on a large flight must not reserve the whole send queue.
// Increasing from one to four packets should reuse the initial scratch.
func TestPartialAckScratch(t *testing.T) {
	c := New(1472, 0)
	for pn := range uint64(512) {
		if err := c.OnPacketSent(Application, SentPacket{Number: pn, Bytes: 1440, SentAt: epoch, AckEliciting: true, InFlight: true, Frames: OneFrame(pn)}); err != nil {
			t.Fatal(err)
		}
	}
	var scratch []SentPacket
	var next uint64
	for _, n := range []uint64{1, 2, 4} {
		acked, lost, err := c.AppendAcknowledged(scratch, Application, []Range{{Smallest: next, Largest: next + n - 1}}, 0, nil, epoch.Add(time.Millisecond))
		if err != nil || len(lost) > 0 || len(acked) != int(n) || cap(acked) != 4 {
			t.Fatal(err, len(lost), len(acked), cap(acked))
		}
		if scratch != nil && &acked[0] != &scratch[:1][0] {
			t.Fatal("small ACK reallocated scratch")
		}
		for _, p := range acked {
			if p.Number != next || p.Frames.Values()[0] != next {
				t.Fatalf("packet %d missing", next)
			}
			next++
		}
		clear(acked)
		scratch = acked[:0]
	}
	if c.BytesInFlight() != 505*1440 || c.spaces[Application].sent[0].Number != 7 {
		t.Fatal("unexpected flight after partial ACKs")
	}
}
