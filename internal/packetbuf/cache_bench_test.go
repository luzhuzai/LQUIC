package packetbuf

import (
	"strconv"
	"testing"
)

// Each turn owns a complete flight before returning any blocks.
func BenchmarkPacketFlight(b *testing.B) {
	for _, n := range []int{1, 16, 128, 733} {
		b.Run(strconv.Itoa(n), func(b *testing.B) {
			blocks := make([]*[PathSize]byte, n)
			b.ReportAllocs()
			for b.Loop() {
				for i := range blocks {
					blocks[i] = GetPath()
				}
				for _, ptr := range blocks {
					PutPath(ptr)
				}
			}
		})
	}
}

func BenchmarkParallelPacketFlight(b *testing.B) {
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		var blocks [64]*[Size]byte
		for pb.Next() {
			for i := range blocks {
				blocks[i] = Get()
			}
			for _, ptr := range blocks {
				Put(ptr)
			}
		}
	})
}

// Both builders overwrite the same packet. The first also initializes the
// prefix before assembly. Include the reserved capacity in both cases.
func BenchmarkPacketOutput(b *testing.B) {
	var src [PathSize]byte
	for _, n := range []int{48, 1200, 1452} {
		for _, name := range []string{"cleared", "overwrite"} {
			b.Run(name+"/"+strconv.Itoa(n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					var dst []byte
					if name == "cleared" {
						dst = GetPath()[:0]
					} else {
						dst = OutputTarget(n)
					}
					dst = append(dst, src[:n]...)
					PutPath((*[PathSize]byte)(dst[:cap(dst)]))
				}
			})
		}
	}
}
