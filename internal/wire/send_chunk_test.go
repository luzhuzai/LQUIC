package wire

import (
	"bytes"
	"testing"
)

func TestSendChunkOwnership(t *testing.T) {
	c := AcquireChunk()
	data := c.Bytes()
	for i := range data {
		data[i] = byte(i)
	}
	views := []StreamFrame{{Data: data[5:905:905]}, {Data: data[905:2079:2079]}}
	c.Bind(views)
	head, tail := views[0], views[1]
	if &head.Data[0] != &data[5] || &tail.Data[0] != &data[905] || cap(head.Data) != len(head.Data) {
		t.Fatal("views must share storage without append space")
	}
	c.Release()
	probe := head
	probe.Detach()
	if probe.chunk != nil || &probe.Data[0] == &head.Data[0] || c.refs.Load() != 2 {
		t.Fatal("a probe needs its own copy without taking the original's reference")
	}
	before := tail.Data[0]
	head.ExtendOwned([]byte{73})
	if head.chunk != nil || tail.Data[0] != before || c.refs.Load() != 1 || !bytes.Equal(probe.Data, data[5:905]) {
		t.Fatal("tail extension did not isolate its prefix")
	}
	head.ReleaseData()
	probe.ReleaseData()
	tail.ReleaseData()
	tail.ReleaseData()
	if tail.chunk != nil || tail.Data != nil {
		t.Fatal("released view still attached")
	}
}

func TestSendChunkClearsPreviousBody(t *testing.T) {
	c := AcquireChunk()
	for i := range c.Bytes() {
		c.Bytes()[i] = 0xff
	}
	c.Release()
	next := AcquireChunk()
	defer next.Release()
	for _, b := range next.Bytes() {
		if b != 0 {
			t.Fatal("reader can observe a prior response")
		}
	}
}

func TestOwnPrefixSharedLifetime(t *testing.T) {
	for _, size := range []int{512, 1152, 1408, 1536, 4032, 4096} {
		block := make([]byte, size)
		for i := range block {
			block[i] = byte(1 + i*13)
		}
		data := bytes.Repeat(block, 4)
		data[len(data)-1] ^= 1
		var a StreamFrame
		if n := a.OwnPrefix(data, size); n != 3 || a.chunk == nil || len(a.Data) != cap(a.Data) {
			t.Fatal("bad run", size, n)
		}
		c := a.chunk
		b, last := a, a
		clear(data)
		pto := a
		pto.Detach()
		a.ReleaseData()
		a.ReleaseData()
		if c.refs.Load() != 2 || pto.chunk != nil || &pto.Data[0] == &last.Data[0] {
			t.Fatal("probe or release changed ownership")
		}
		b.Data = b.Data[:size-1]
		b.ExtendOwned([]byte{0, 1})
		if c.refs.Load() != 1 || !bytes.Equal(last.Data, block) || !bytes.Equal(pto.Data, block) {
			t.Fatal("truncated write corrupted sibling", size)
		}
		b.ReleaseData()
		last.ReleaseData()
		if last.chunk != nil || last.Data != nil {
			t.Fatal("last reference not dropped")
		}
	}
}
