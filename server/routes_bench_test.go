package server

import (
	"encoding/binary"
	"fmt"
	"testing"
)

// BenchmarkServerRouteChurn times inserting and removing a connection with
// four CIDs and a reset token. Background routes stay live across iterations.
// Packet I/O, TLS, and the scheduler are intentionally excluded.
func BenchmarkServerRouteChurn(b *testing.B) {
	for _, n := range []int{0, 100, 1000, 10000} {
		b.Run(fmt.Sprintf("background=%d", n), func(b *testing.B) {
			s := routeTestServer(b)
			for i := range n {
				p := addTestPeer(s, fmt.Sprintf("p%07d", i), fmt.Sprintf("x%07d", i), fmt.Sprintf("y%07d", i), fmt.Sprintf("z%07d", i))
				var token [16]byte
				binary.BigEndian.PutUint64(token[:], uint64(i))
				p.indexPeerToken(token[:], true)
			}
			token := []byte("bench-peer-token")
			b.ReportAllocs()
			for b.Loop() {
				p := addTestPeer(s, "measured", "initial1", "rotated1", "rotated2")
				p.indexPeerToken(token, true)
				s.removeConnection(p)
			}
			if len(s.active) != n || len(s.routes) != n*4 || len(s.resetRoutes) != n {
				b.Fatal("unexpected background route count")
			}
		})
	}
}
