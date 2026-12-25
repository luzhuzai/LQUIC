//go:build darwin || linux

package udpio

import (
	"bytes"
	"net"
	"testing"
)

// Include the copy into the two iovecs, transfer, and queue release, but
// exclude the kernel and scheduler. Exercise both single packets and bursts.
func BenchmarkConnectedHandoff(b *testing.B) {
	for _, tc := range []struct {
		name string
		n    int
	}{
		{"ack", 58}, {"short", 277}, {"initial", 1200}, {"path", 1472}, {"spill", 4088},
	} {
		b.Run(tc.name, func(b *testing.B) {
			v := connectedVector()
			defer releaseVector(v)
			if v.owned == nil {
				b.Fatal("missing vector")
			}
			s := &Socket{remote: &net.UDPAddr{}}
			payload := bytes.Repeat([]byte{1}, tc.n)
			var packets [readBatch]receivedPacket
			for i := range v.headers {
				v.headers[i].SetControllen(0)
				v.headers[i].Flags = 0
				setVectorLength(&v.headers[i].dataLen, tc.n)
			}
			b.ReportAllocs()
			for b.Loop() {
				ready := packets[:0]
				for i := range v.headers {
					n := copy(v.owned.head[i][:], payload)
					copy(v.data[i][pathDatagramSize:], payload[n:])
					ready = s.appendVectorPacket(ready, v, i)
				}
				for _, p := range ready {
					if len(p.data) != tc.n {
						b.Fatal("size")
					}
					ReleaseDatagram(p.data)
				}
			}
		})
	}
}
