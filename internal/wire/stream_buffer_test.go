package wire

import (
	"bytes"
	"testing"
)

func TestStreamDataOwnership(t *testing.T) {
	b := []byte("abcdef")
	f := StreamFrame{Data: b[:3]}
	f.ExtendOwned([]byte("ghi"))
	if string(f.Data) != "abcghi" || string(b) != "abcdef" {
		t.Fatal("extended into adjacent frame")
	}
	f.OwnData(bytes.Repeat([]byte{7}, 1200))
	probe := f
	probe.Detach()
	f.ExtendOwned(bytes.Repeat([]byte{1}, 400))
	if !f.pooled || cap(f.Data) != largeStreamBlockSize || len(f.Data) != 1600 || !bytes.Equal(f.Data[:1200], probe.Data) {
		t.Fatal("oversized append")
	}
	for range 100 {
		var g StreamFrame
		g.OwnData(make([]byte, 1200))
		g.ReleaseData()
	}
	if !bytes.Equal(probe.Data, bytes.Repeat([]byte{7}, 1200)) {
		t.Fatal("probe aliases pool")
	}
}

func TestLargeStreamDataOwnership(t *testing.T) {
	var f StreamFrame
	f.OwnData(bytes.Repeat([]byte{5}, 4000))
	if !f.pooled {
		t.Fatal("unpooled large data")
	}
	copyFrame := f
	copyFrame.Detach()
	f.Data = f.Data[:5]
	f.ReleaseData()
	f.OwnData(bytes.Repeat([]byte{3}, 4000))
	f.ExtendOwned(make([]byte, 200))
	if f.pooled || len(f.Data) != 4200 || f.Data[3999] != 3 {
		t.Fatal("invalid append past pool size")
	}
	if !bytes.Equal(copyFrame.Data, bytes.Repeat([]byte{5}, 4000)) {
		t.Fatal("detached probe overwritten")
	}
}

func TestStreamBlockTransitions(t *testing.T) {
	var f StreamFrame
	source := bytes.Repeat([]byte("abc"), 1400)
	for _, tc := range []struct{ n, capacity int }{
		{511, 511}, {512, 1152}, {1145, 1152}, {1152, 1152},
		{1153, 1408}, {1397, 1408}, {1408, 1408}, {1409, 1536},
		{1536, 1536}, {1537, 4096}, {4096, 4096}, {4097, 4097},
	} {
		var probe StreamFrame
		probe.OwnData(source[:tc.n])
		if cap(probe.Data) != tc.capacity || !bytes.Equal(probe.Data, source[:tc.n]) {
			t.Fatal("copy", tc, cap(probe.Data))
		}
		if len(f.Data) == 0 {
			f.OwnData(source[:tc.n])
		} else {
			f.ExtendOwned(source[len(f.Data):tc.n])
		}
		if cap(f.Data) != tc.capacity || !bytes.Equal(f.Data, source[:tc.n]) {
			t.Fatal("grow", tc, cap(f.Data))
		}
		probe.Data = probe.Data[:1]
		probe.ReleaseData()
	}
}

func TestStreamBlockDetachedAfterTruncation(t *testing.T) {
	for _, n := range []int{1145, 1397, 1450} {
		var f StreamFrame
		body := bytes.Repeat([]byte{42}, n)
		f.OwnData(body)
		probe := f
		probe.Detach()
		f.Data = f.Data[:0]
		f.ReleaseData()
		f.OwnData(make([]byte, n))
		if !bytes.Equal(probe.Data, body) {
			t.Fatal("aliased probe", n)
		}
		f.ReleaseData()
	}
}
