package recovery

import (
	"strconv"
	"testing"
	"time"
)

// BenchmarkBurstLoss includes rebuilding the same flight on every pass.
// The late-ACK history is reused across iterations.
func BenchmarkBurstLoss(b *testing.B) {
	for _, n := range []int{1, 16, 128, 512} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			c := New(1200, 0)
			d := &c.spaces[Application]
			src := make([]SentPacket, n)
			for i := range src {
				src[i] = SentPacket{Number: uint64(i), SentAt: epoch, InFlight: true, AckEliciting: true, Bytes: 1200}
			}
			d.storage = make([]SentPacket, n)
			d.hasAcked, d.largestAcked = true, uint64(n+3)
			now := epoch.Add(time.Millisecond)
			b.ReportAllocs()
			for b.Loop() {
				d.sent = d.storage[:n]
				copy(d.sent, src)
				c.Congestion.BytesInFlight = n * 1200
				lost := c.detectLost(Application, d, now, n*1200)
				if len(lost) != n || c.BytesInFlight() != 0 {
					b.Fatal("incomplete loss")
				}
			}
		})
	}
}
