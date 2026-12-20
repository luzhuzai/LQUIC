package recovery

import (
	"math/rand"
	"testing"
	"time"
)

// An old lost packet can be appended after a newer ACK-only packet.
// A later ACK may still fill any gap even after the largest PN advances.
func TestAuxiliaryHistoryOutOfOrder(t *testing.T) {
	c := New(1200, 0)
	d := &c.spaces[Application]
	d.sentRanges = []Range{{Smallest: 0, Largest: 2000}}
	d.hasSent, d.largestSent = true, 2000
	for _, n := range []uint64{850, 151, 998, 7, 420, 421, 415, 990, 422} {
		d.remember(SentPacket{Number: n, SentAt: epoch, Bytes: 1200})
	}
	check := func(rs []Range, want ...uint64) {
		t.Helper()
		acked, lost, err := c.OnAckReceived(Application, rs, 0, epoch.Add(time.Millisecond))
		if err != nil || len(acked)+len(lost) != 0 {
			t.Fatalf("unexpected ACK results: %v", err)
		}
		if len(d.auxiliary) != len(want) {
			t.Fatalf("retained %d, want %d", len(d.auxiliary), len(want))
		}
		for i, n := range want {
			if d.auxiliary[i].Number != n {
				t.Fatalf("index %d: got %d want %d", i, d.auxiliary[i].Number, n)
			}
		}
	}
	check([]Range{{Smallest: 1000, Largest: 1200}}, 850, 151, 998, 7, 420, 421, 415, 990, 422)
	check([]Range{{Smallest: 830, Largest: 852}, {Smallest: 420, Largest: 421}, {Smallest: 150, Largest: 151}}, 998, 7, 415, 990, 422)
	check([]Range{{Smallest: 990, Largest: 998}, {Smallest: 415, Largest: 415}}, 7, 422)
	check([]Range{{Smallest: 7, Largest: 422}})
}

func BenchmarkLateAckHistory(b *testing.B) {
	for _, tc := range []struct {
		name   string
		ranges []Range
	}{
		{"cumulative", []Range{{Smallest: 1100, Largest: 7000}}},
		{"gaps", []Range{{Smallest: 1800, Largest: 7000}, {Smallest: 1600, Largest: 1620}, {Smallest: 1300, Largest: 1500}}},
		{"older", []Range{{Smallest: 1800, Largest: 7000}, {Smallest: 951, Largest: 951}, {Smallest: 41, Largest: 41}}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := New(1200, 0)
			d := &c.spaces[Application]
			d.hasSent, d.largestSent = true, 7000
			d.sentRanges = []Range{{Smallest: 0, Largest: 7000}}
			for i := range maxAuxiliary {
				d.remember(SentPacket{Number: uint64(i), SentAt: epoch, Bytes: 1200})
			}
			now := epoch.Add(time.Second)
			for b.Loop() {
				if _, _, err := c.OnAckReceived(Application, tc.ranges, 0, now); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// Compare history trimming with a simple membership check across eviction,
// descending ranges, duplicate feedback and reordered loss reports.
func TestLateACKHistoryAgainstReference(t *testing.T) {
	random := rand.New(rand.NewSource(9369))
	c := New(1200, 0)
	d := &c.spaces[Application]
	d.hasSent, d.largestSent = true, 20000
	d.sentRanges = []Range{{Smallest: 0, Largest: 20000}}
	var want []uint64
	order := random.Perm(20000)
	for round := range 180 {
		for _, n := range order[round*100 : (round+1)*100] {
			if len(want) == maxAuxiliary {
				want = want[maxAuxiliary/2:]
			}
			want = append(want, uint64(n))
			d.remember(SentPacket{Number: uint64(n), SentAt: epoch, Bytes: 1200})
		}
		var rs []Range
		for j := range 10 {
			n := uint64((9-j)*2000 + random.Intn(1800))
			rs = append(rs, Range{Smallest: n, Largest: n + uint64(random.Intn(170))})
		}
		if _, _, err := c.OnAckReceived(Application, rs, 0, epoch.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		keep := want[:0]
		for _, n := range want {
			covered := false
			for _, r := range rs {
				if n >= r.Smallest && n <= r.Largest {
					covered = true
					break
				}
			}
			if !covered {
				keep = append(keep, n)
			}
		}
		want = keep
		if len(d.auxiliary) != len(want) {
			t.Fatalf("round %d: retained %d want %d", round, len(d.auxiliary), len(want))
		}
		for i, n := range want {
			if d.auxiliary[i].Number != n || n > d.auxMax {
				t.Fatalf("round %d: record %d, want %d", round, i, n)
			}
		}
	}
}
