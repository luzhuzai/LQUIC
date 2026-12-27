package recovery

import (
	"testing"
	"time"
)

func BenchmarkAcknowledgeFlight(b *testing.B) {
	for _, tc := range []struct {
		name    string
		packets int
		gap     bool
		ackOnly bool
	}{
		{"one", 1, false, false}, {"two", 2, false, false}, {"single-gap", 2, true, false},
		{"turn", 16, false, false}, {"burst", 64, false, false}, {"sparse", 64, false, true},
		{"window", 128, false, false}, {"large", 256, false, false}, {"large-gap", 256, true, false}, {"jumbo", 768, false, false},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := New(1472, 0)
			var pn uint64
			var rs [2]Range
			var scratch []SentPacket
			frames := OneFrame(123)
			t := epoch
			b.ReportAllocs()
			for b.Loop() {
				start := pn
				n := tc.packets
				for i := range n {
					p := SentPacket{Number: pn, SentAt: t, Bytes: 1440, AckEliciting: true, InFlight: true, Frames: frames}
					if err := c.OnPacketSent(Application, p); err != nil {
						b.Fatal(err)
					}
					pn++
					if tc.ackOnly && i%5 == 2 {
						if err := c.OnPacketSent(Application, SentPacket{Number: pn, SentAt: t, Bytes: 48}); err != nil {
							b.Fatal(err)
						}
						pn++
					}
				}
				rs[0] = Range{Smallest: start, Largest: pn - 1}
				count := 1
				if tc.gap {
					rs[0].Smallest = pn - 1
					if n > 2 {
						rs[1] = Range{Smallest: start, Largest: pn - 3}
						count = 2
					}
					n--
				}
				acked, lost, err := c.AppendAcknowledged(scratch, Application, rs[:count], 0, nil, t.Add(time.Millisecond))
				if err != nil || len(lost) != 0 || len(acked) != n {
					b.Fatal(err, len(lost), len(acked), n)
				}
				clear(acked)
				if cap(acked) <= 128 {
					scratch = acked[:0]
				}
				if tc.gap {
					rs[0] = Range{Smallest: pn - 2, Largest: pn - 2}
					acked, lost, err = c.AppendAcknowledged(scratch, Application, rs[:1], 0, nil, t.Add(time.Millisecond))
					if err != nil || len(lost) != 0 || len(acked) != 1 {
						b.Fatal(err, len(lost), len(acked))
					}
					clear(acked)
					if cap(acked) <= 128 {
						scratch = acked[:0]
					}
				}
				t = t.Add(2 * time.Millisecond)
			}
		})
	}
}

func BenchmarkPartialAckOnLargeFlight(b *testing.B) {
	for _, tc := range []struct {
		name string
		n    uint64
	}{{"one", 1}, {"two", 2}, {"four", 4}} {
		b.Run(tc.name, func(b *testing.B) {
			c := New(1472, 0)
			var pn uint64
			send := func(count uint64) {
				for range count {
					if err := c.OnPacketSent(Application, SentPacket{Number: pn, SentAt: epoch, Bytes: 1440, AckEliciting: true, InFlight: true}); err != nil {
						b.Fatal(err)
					}
					pn++
				}
			}
			send(512)
			var scratch []SentPacket
			rs := make([]Range, 1)
			b.ReportAllocs()
			for b.Loop() {
				rs[0] = Range{Smallest: pn - 512, Largest: pn - 512 + tc.n - 1}
				acked, lost, err := c.AppendAcknowledged(scratch, Application, rs, 0, nil, epoch.Add(time.Millisecond))
				if err != nil || len(lost) > 0 || len(acked) != int(tc.n) || cap(acked) > 4 {
					b.Fatal(err, len(lost), len(acked), cap(acked))
				}
				clear(acked)
				scratch = acked[:0]
				send(tc.n)
			}
		})
	}
}
