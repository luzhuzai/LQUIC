package wire

import (
	"sync"
	"sync/atomic"
)

// SendChunk is exclusive while the producer fills it. Once submitted,
// both the producer and every queued fragment hold one reference. Loss
// transfers the original fragment to the resend queue without a new ref.
// A connection abandoning its frames also abandons the chunk to the GC.
type SendChunk struct {
	storage *[32 << 10]byte
	refs    atomic.Int32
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
	if c.refs.Add(-1) == 0 {
		sendChunks.Put(c)
	}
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
