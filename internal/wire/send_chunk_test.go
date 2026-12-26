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
