package recovery

import (
	"reflect"
	"strconv"
	"testing"
	"time"
)

// Compare against the caller-owned API. ACK-only packets create gaps in
// the flight even when all packet numbers in an ACK interval were sent.
func TestBorrowedAckPrefix(t *testing.T) {
	a, b := New(1472, 0), New(1472, 0)
	var scratch []SentPacket
	for round := range 16 {
		start := uint64(round) * 768
		at := epoch.Add(time.Duration(round) * time.Second)
		for i := range uint64(768) {
			inFlight := i%11 != 3
			for _, c := range []*Controller{a, b} {
				p := SentPacket{Number: start + i, SentAt: at.Add(time.Duration(i / 8)), Bytes: 1440, InFlight: inFlight, AckEliciting: inFlight}
				if inFlight {
					p.Frames = OneFrame(i)
				}
				if err := c.OnPacketSent(Application, p); err != nil {
					t.Fatal(err)
				}
			}
		}
		d := &a.spaces[Application]
		for _, end := range []uint64{0, 3, 19, 19, 63, 127, 511, 767} {
			prev := d.sent
			rs := []Range{{Smallest: start, Largest: start + end}}
			if start > 0 {
				rs = append(rs, Range{Largest: start - 2})
			}
			now := at.Add(time.Millisecond)
			got, lost, err := a.TakeAcknowledged(&scratch, Application, rs, 0, nil, now)
			want, other, err2 := b.OnAckReceived(Application, rs, 0, now)
			if err != nil || err2 != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(lost, other) {
				t.Fatalf("round %d, last %d: mismatched acknowledged or lost packets", round, end)
			}
			if scratch != nil || cap(got) != len(got) || len(got) > 0 && &got[0] != &prev[0] {
				t.Fatalf("round %d, last %d: not a bounded loan", round, end)
			}
			clear(got)
			if !reflect.DeepEqual(&a.spaces[Application], &b.spaces[Application]) || a.RTT != b.RTT || a.Congestion != b.Congestion {
				t.Fatal("history, RTT or credit changed")
			}
		}
		if len(d.sent) != 0 || a.BytesInFlight() != 0 {
			t.Fatal("flight did not drain")
		}
		for i, p := range d.storage[:cap(d.storage)] {
			if p.Frames.Values() != nil || !p.SentAt.IsZero() {
				t.Fatalf("retained packet %d", i)
			}
		}
	}
}

// A second range can outgrow scratch after the first has filled it.
// Clear those temporary references without clearing the outstanding gap.
func TestBorrowedAckWithHole(t *testing.T) {
	c := New(1472, 0)
	const n = MaxAckScratch
	scratch := make([]SentPacket, 0, n)
	for i := range n + 2 {
		p := SentPacket{Number: uint64(i), SentAt: epoch, Bytes: 1440, InFlight: true, AckEliciting: true, Frames: OneFrame(i)}
		if err := c.OnPacketSent(Application, p); err != nil {
			t.Fatal(err)
		}
	}
	rs := []Range{{Smallest: n + 1, Largest: n + 1}, {Largest: n - 1}}
	got, lost, err := c.TakeAcknowledged(&scratch, Application, rs, 0, nil, epoch.Add(time.Millisecond))
	if err != nil || len(lost) > 0 || len(got) != n+1 || cap(scratch) != n || got[n].Number != n+1 {
		t.Fatal(err, len(lost), len(got), cap(scratch))
	}
	for i, p := range scratch[:cap(scratch)] {
		if p.Frames.Values() != nil || got[i].Frames.Values()[0] != i {
			t.Fatalf("scratch slot %d", i)
		}
	}
	clear(got)
	gap := c.spaces[Application].sent
	if len(gap) != 1 || gap[0].Frames.Values()[0] != n || c.BytesInFlight() != 1440 {
		t.Fatal("changed gap")
	}
	got, lost, err = c.TakeAcknowledged(&scratch, Application, []Range{{Largest: n + 1}}, 0, nil, epoch.Add(2*time.Millisecond))
	if err != nil || len(lost) > 0 || len(got) != 1 || got[0].Number != n {
		t.Fatal("missing gap")
	}
	clear(got)
}

func TestLatestPacketWithEqualSendTimes(t *testing.T) {
	c := New(1472, 0)
	var scratch []SentPacket
	for i, dt := range []time.Duration{4, 4, 3, 4, 2} {
		if err := c.OnPacketSent(Application, SentPacket{Number: uint64(i), SentAt: epoch.Add(dt), InFlight: true, AckEliciting: true, Bytes: 100}); err != nil {
			t.Fatal(err)
		}
	}
	d := &c.spaces[Application]
	if d.latestPN != 3 {
		t.Fatal("equal send times should prefer the last packet")
	}
	for i, dt := range []time.Duration{4, 4, 4, 2, 0} {
		acked, _, err := c.TakeAcknowledged(&scratch, Application, []Range{{Largest: uint64(i)}}, 0, nil, epoch.Add(time.Millisecond))
		if err != nil {
			t.Fatal(err)
		}
		clear(acked)
		var want time.Time
		if dt > 0 {
			want = epoch.Add(dt)
		}
		if d.latest != want {
			t.Fatalf("ACK %d: got %v want %v", i, d.latest, want)
		}
	}
}

// Keep both handshake spaces in the allocation count. Only recovery
// metadata is measured. Every packet points at the same dummy frame.
func BenchmarkColdFlight(b *testing.B) {
	for _, n := range []int{1, 4, 16, 32, 128, 733} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			frames := OneFrame(123)
			b.ReportAllocs()
			for b.Loop() {
				c := New(1472, 0)
				var scratch []SentPacket
				for _, space := range []Space{Initial, Handshake, Application} {
					k := n
					if space != Application {
						k = 2
					}
					for i := range k {
						if err := c.OnPacketSent(space, SentPacket{Number: uint64(i), Bytes: 1440, SentAt: epoch.Add(time.Duration(i)), AckEliciting: true, InFlight: true, Frames: frames}); err != nil {
							b.Fatal(err)
						}
					}
					acked, lost, err := c.TakeAcknowledged(&scratch, space, []Range{{Smallest: 0, Largest: uint64(k - 1)}}, 0, nil, epoch.Add(time.Millisecond))
					if err != nil || len(acked) != k || len(lost) != 0 {
						b.Fatal(err)
					}
					clear(acked)
					if space != Application {
						c.DiscardPacketNumberSpace(space)
					}
				}
			}
		})
	}
}

// A caller may preallocate more than the cache budget. Clearing that
// allocation after collecting an out-of-order ACK must not erase the result.
func TestBorrowedAckOversizedScratch(t *testing.T) {
	c := New(1472, 0)
	for i := range uint64(2) {
		if err := c.OnPacketSent(Application, SentPacket{Number: i, SentAt: epoch, Bytes: 1200, InFlight: true, AckEliciting: true, Frames: OneFrame(i)}); err != nil {
			t.Fatal(err)
		}
	}
	scratch := make([]SentPacket, 0, MaxAckScratch+1)
	got, lost, err := c.TakeAcknowledged(&scratch, Application, []Range{{Smallest: 1, Largest: 1}}, 0, nil, epoch.Add(time.Millisecond))
	if err != nil || len(lost) != 0 || len(got) != 1 || got[0].Number != 1 || len(got[0].Frames.Values()) != 1 || got[0].Frames.Values()[0] != uint64(1) || c.BytesInFlight() != 1200 || cap(scratch) > MaxAckScratch {
		t.Fatalf("out-of-order ACK: got %v, lost %v, flight %d, cap %d, err %v", got, lost, c.BytesInFlight(), cap(scratch), err)
	}
	clear(got)
}
