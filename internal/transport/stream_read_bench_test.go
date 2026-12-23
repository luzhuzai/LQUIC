package transport

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/streams"
)

// Include reassembly and accounting. "armed" also delivers and consumes
// a readable notification. Payload-only rows guard the normal Read path.
func BenchmarkStreamReadShape(b *testing.B) {
	header := []byte{0, 0x80, 0, 128, 0}
	body := make([]byte, 1410)
	for _, tc := range []struct {
		name              string
		data              []byte
		integers, payload int
		armed             bool
	}{
		{"one-byte", []byte{63}, 1, 0, false},
		{"data-header", header, 2, 0, false},
		{"four-byte", header[1:], 1, 0, false},
		{"eight-byte", []byte{0xc0, 0, 0, 0, 0, 0, 1, 2}, 1, 0, false},
		{"ordinary", body, 0, len(body), false},
		{"header-with-1K", append([]byte{0, 0x44, 0}, body[:1024]...), 2, 1024, false},
		{"armed-body", body, 0, len(body), true},
		{"armed-header", header, 2, 0, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			c := resetConnection()
			c.streamManager = streams.NewManager(streams.Config{ReceiveMaxData: 1 << 52, ReceiveMaxStreamData: 1 << 52})
			inner, err := c.streamManager.Open(0, true, true)
			if err != nil {
				b.Fatal(err)
			}
			s := &Stream{c, inner}
			var ready <-chan struct{}
			if tc.armed {
				ready = inner.Readable()
			}
			dst := make([]byte, tc.payload)
			var offset uint64
			b.ReportAllocs()
			for b.Loop() {
				if err := inner.Receive(offset, tc.data, false); err != nil {
					b.Fatal(err)
				}
				if ready != nil {
					<-ready
				}
				for range tc.integers {
					if _, err := ReadVarInt(s); err != nil {
						b.Fatal(err)
					}
				}
				if tc.payload > 0 {
					if n, err := s.Read(dst); err != nil || n != tc.payload {
						b.Fatal(n, err)
					}
				}
				offset += uint64(len(tc.data))
			}
		})
	}
}
