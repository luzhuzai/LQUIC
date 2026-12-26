package streams

import (
	"bytes"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Credit ends inside an equal run. Subsequent writes may replace any
// bytes the caller did not submit, including the rest of the last block.
func TestRepeatedWriteCreditCut(t *testing.T) {
	const size = 4032
	const credit = 2*size + 19
	const full = 3 * size
	var q SendQueue
	q.Start(3, size+1, false, func() {}, nil)
	m := NewManager(Config{SendMaxData: credit, SendMaxStreamData: credit})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	p := bytes.Repeat([]byte{0x45}, full)
	if n, err := s.BufferWrite(&q, p, true, 0); err != nil || n != credit || s.SendClosed() {
		t.Fatal("partial grant", n, err)
	}
	clear(p)
	m.UpdateSendLimits(full, full)
	m.UpdateSendStreamLimit(s.ID(), full)
	for i := credit; i < len(p); i++ {
		p[i] = 0xff
	}
	if n, err := s.BufferWrite(&q, p[credit:], true, 0); err != nil || n != full-credit || !s.SendClosed() {
		t.Fatal("extended grant", n, err)
	}
	clear(p)
	var got []byte
	q.Drain(func(f wire.StreamFrame) {
		defer f.ReleaseData()
		if int(f.Offset) != len(got) || len(f.Data) != size || f.Fin != (len(got) == 2*size) {
			t.Fatal("incorrect ACK unit", f.Offset, len(f.Data), f.Fin)
		}
		got = append(got, f.Data...)
	})
	want := append(bytes.Repeat([]byte{0x45}, credit), bytes.Repeat([]byte{0xff}, full-credit)...)
	if !bytes.Equal(got, want) {
		t.Fatal("partial submission borrowed bytes beyond credit or aliased an earlier frame")
	}
}
