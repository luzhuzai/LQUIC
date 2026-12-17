package transport

import (
	"bytes"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestWriteFillsPreviousStreamFrame(t *testing.T) {
	c := resetConnection()
	c.cfg.MaxDatagramSize = 1200
	c.state = StateEstablished
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	st, err := c.streamManager.Open(3, false, true)
	if err != nil {
		t.Fatal(err)
	}
	c.streamManager.UpdateSendStreamLimit(3, 65536)
	c.streamManager.UpdateSendLimits(65536, 0)
	s := &Stream{c, st}
	header := []byte{10, 9, 8}
	body := bytes.Repeat([]byte("b"), 2*c.streamPayload(3)-len(header))
	want := append(bytes.Clone(header), body...)
	for _, p := range [][]byte{header, body} {
		if n, e := s.Write(p); e != nil || n != len(p) {
			t.Fatal(n, e)
		}
		clear(p)
	}
	if e := s.Close(); e != nil {
		t.Fatal(e)
	}
	if len(c.pending) != 2 {
		t.Fatalf("expected two full frames, got %d", len(c.pending))
	}
	var got []byte
	for i, q := range c.pending {
		f := q.frame.(wire.StreamFrame)
		if f.Offset != uint64(len(got)) || len(f.Data) != c.streamPayload(3) || f.Fin != (i == 1) {
			t.Fatal(i, f.Offset, len(f.Data), f.Fin)
		}
		got = append(got, f.Data...)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("pending stream data changed")
	}
}
