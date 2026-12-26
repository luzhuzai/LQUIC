package wire

import (
	"bytes"
	"sync"
	"sync/atomic"
)

// SendChunk holds a producer buffer or one shared block of a write.
// Each queued fragment holds one reference. AcquireChunk gives the
// producer an additional reference until it finishes submitting.
// Loss transfers the original fragment to the resend queue.
// A connection abandoning its frames also abandons the chunk to the GC.
type SendChunk struct {
	storage *[32 << 10]byte
	// Keep SendChunk comparable. Allocate the slice header only once per
	// pooled run descriptor and clear it when its final frame retires.
	repeated *[]byte
	refs     atomic.Int32
}

var sendChunks = sync.Pool{New: func() any { return &SendChunk{storage: new([32 << 10]byte)} }}

func AcquireChunk() *SendChunk {
	c := sendChunks.Get().(*SendChunk)
	c.refs.Store(1)
	// The next io.Reader can inspect the entire destination.
	clear(c.storage[:])
	return c
}

// Bytes must not be modified after submission.
func (c *SendChunk) Bytes() []byte { return c.storage[:] }

func (c *SendChunk) Release() {
	if c.refs.Add(-1) != 0 {
		return
	}
	if c.repeated != nil {
		ReleaseStreamBlock(*c.repeated)
		*c.repeated = nil
		repeatedChunks.Put(c)
		return
	}
	sendChunks.Put(c)
}

// Bind attaches one reference to each newly constructed, unpublished
// view of this chunk. The producer takes the references in one operation.
// Fragments can then be released independently and in any order.
func (c *SendChunk) Bind(frames []StreamFrame) {
	c.refs.Add(int32(len(frames)))
	for i := range frames {
		frames[i].chunk = c
	}
}

// A repeated run shares one regular STREAM block. Only the bookkeeping
// object has its own pool. There is no lookup across writes or streams.
var repeatedChunks = sync.Pool{New: func() any { return &SendChunk{repeated: new([]byte)} }}

// OwnPrefix copies the first n bytes of a bounded write reservation. It
// returns the exact number of full frames that may share that snapshot.
// The caller publishes all copies together before releasing the stream lock.
func (f *StreamFrame) OwnPrefix(data []byte, n int) int {
	// Adjacent records often differ only in the trailer. Reject them
	// before scanning a long equal prefix. A match still requires all bytes.
	if n < 512 || n > largeStreamBlockSize || len(data) < 2*n ||
		data[n-1] != data[2*n-1] || !bytes.Equal(data[:n], data[n:2*n]) {
		f.OwnData(data[:n])
		return 1
	}
	count := 2
	for rest := data[2*n:]; len(rest) >= n && bytes.Equal(data[:n], rest[:n]); rest = rest[n:] {
		count++
	}
	// The producer has no reference once these frames are initialized.
	// Keep the original capacity private for the last release. A subsequent
	// append must first detach, even after a reliable reset shortens a view.
	c := repeatedChunks.Get().(*SendChunk)
	block := CopyStreamBlock(data[:n])
	*c.repeated = block
	c.refs.Store(int32(count))
	f.Data, f.chunk, f.pooled = block[:n:n], c, false
	return count
}
