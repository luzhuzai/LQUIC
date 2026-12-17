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
