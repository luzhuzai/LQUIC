package wire

import "sync"

const (
	streamBlockSize      = 1536
	largeStreamBlockSize = 4096
)

var streamBlocks = sync.Pool{New: func() any { return new([streamBlockSize]byte) }}
var largeStreamBlocks = sync.Pool{New: func() any { return new([largeStreamBlockSize]byte) }}

func streamStorage(n int) ([]byte, bool) {
	switch {
	case n < 512 || n > largeStreamBlockSize:
		return make([]byte, n), false
	case n <= streamBlockSize:
		return streamBlocks.Get().(*[streamBlockSize]byte)[:n], true
	default:
		return largeStreamBlocks.Get().(*[largeStreamBlockSize]byte)[:n], true
	}
}

// OwnData copies application bytes before Write returns. A block moves
// from the queue into one recovery record, and back on loss. Probes must
// detach before making a second record. Abandoned blocks remain GC-safe.
func (f *StreamFrame) OwnData(b []byte) {
	f.Data, f.pooled = streamStorage(len(b))
	copy(f.Data, b)
}

// ExtendOwned appends only to an exclusively queued frame, before sending.
func (f *StreamFrame) ExtendOwned(b []byte) {
	n := len(f.Data) + len(b)
	if f.pooled && n <= cap(f.Data) {
		f.Data = append(f.Data, b...)
		return
	}
	// Once a tiny write is followed by another, leave room for more.
	// Avoid copying the entire prefix for every small append.
	dst, pooled := streamStorage(max(512, n))
	dst = dst[:n]
	copy(dst, f.Data)
	copy(dst[len(f.Data):], b)
	f.ReleaseData()
	f.Data, f.pooled = dst, pooled
}

// Pooled data may be shortened at its end for a reset. Detach before
// changing the slice base or sharing a tail with another queued frame.
func (f *StreamFrame) ReleaseData() {
	if !f.pooled {
		return
	}
	switch cap(f.Data) {
	case streamBlockSize:
		streamBlocks.Put((*[streamBlockSize]byte)(f.Data[:streamBlockSize]))
	case largeStreamBlockSize:
		largeStreamBlocks.Put((*[largeStreamBlockSize]byte)(f.Data[:largeStreamBlockSize]))
	}
	f.pooled = false
	f.Data = nil
}

func (f *StreamFrame) Detach() {
	if f.pooled {
		f.Data = append([]byte(nil), f.Data...)
		f.pooled = false
	}
}
