package streams

import (
	"bytes"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// One submission starts inside a previous frame, contains equal and
// near-equal runs, and ends in a short prefix extended by another write.
func TestRepeatedWriteBoundaries(t *testing.T) {
	const id = 16384 // Four-byte ID.
	for _, size := range []int{1152, 4032} {
		var q SendQueue
		q.Start(16, size+wire.VarIntLen(id), false, func() {}, nil)
		m := NewManager(Config{SendMaxData: 1 << 20, SendMaxStreamData: 1 << 20})
		s, err := m.Open(id, true, true)
		if err != nil {
			t.Fatal(err)
		}

		a := make([]byte, size)
		for i := range a {
			a[i] = byte(1 + i*31)
		}
		b, c := bytes.Clone(a), bytes.Clone(a)
		b[size/2] ^= 1
		c[size-1] ^= 1
		p := bytes.Repeat([]byte{9}, size-1)
		for _, block := range [][]byte{a, a, b, a, a, c, c, a, a[:19]} {
			p = append(p, block...)
		}
		var want []byte
		for i, src := range [][]byte{{42}, p, {0x31, 0x32}} {
			want = append(want, src...)
			if n, err := s.BufferWrite(&q, src, i == 2, 0); err != nil || n != len(src) {
				t.Fatal(size, i, n, err)
			}
			clear(src)
		}
		var frames []wire.StreamFrame
		q.Drain(func(f wire.StreamFrame) { frames = append(frames, f) })
		if len(frames) != 10 {
			t.Fatal(size, len(frames))
		}
		for i, f := range frames {
			start := i * size
			if f.StreamID != id || f.Offset != uint64(start) || f.Fin != (i == len(frames)-1) || !bytes.Equal(f.Data, want[start:min(start+size, len(want))]) {
				t.Fatal("wrong payload, offset or FIN", size, i)
			}
		}
		if &frames[1].Data[0] != &frames[2].Data[0] || &frames[6].Data[0] != &frames[7].Data[0] {
			t.Fatal("equal neighbors did not share their snapshot", size)
		}
		for i := range frames {
			frames[i].ReleaseData()
		}
		q.SetPending(0)
		if q.occupied.Load() != 0 {
			t.Fatal("frame accounting leaked after drain")
		}
	}
}
