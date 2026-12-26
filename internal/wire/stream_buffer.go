package wire

import (
	"sync"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
)

const (
	// Keep the two common full STREAM lengths in separate size classes.
	// Each block is independently recyclable after ACK, even when a gap
	// keeps a neighboring packet outstanding.
	minimumPathBlockSize = 1152
	ethernetBlockSize    = 1408
	streamBlockSize      = packetbuf.PathSize
	largeStreamBlockSize = packetbuf.Size
)

var minimumPathBlocks = sync.Pool{New: func() any { return new([minimumPathBlockSize]byte) }}
var ethernetBlocks = sync.Pool{New: func() any { return new([ethernetBlockSize]byte) }}

func smallStreamBlock(n int) []byte {
	switch {
	case n <= minimumPathBlockSize:
		return minimumPathBlocks.Get().(*[minimumPathBlockSize]byte)[:n]
	case n <= ethernetBlockSize:
		return ethernetBlocks.Get().(*[ethernetBlockSize]byte)[:n]
	default:
		return packetbuf.GetPath()[:n]
	}
}

func streamStorage(n int) ([]byte, bool) {
	if n < 512 || n > largeStreamBlockSize {
		return make([]byte, n), false
	}
	if n <= streamBlockSize {
		return smallStreamBlock(n), true
	}
	return packetbuf.Get()[:n], true
}

// OwnData copies application bytes before Write returns. A block moves
// from the queue into one recovery record, and back on loss. Probes must
// detach before making a second record. Abandoned blocks remain GC-safe.
func (f *StreamFrame) OwnData(b []byte) {
	if n := len(b); n >= 512 && n <= largeStreamBlockSize {
		f.Data, f.pooled = CopyStreamBlock(b), true
		return
	}
	f.Data, f.pooled = make([]byte, len(b)), false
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
	if f.chunk != nil {
		c := f.chunk
		f.chunk = nil
		f.Data = nil
		c.Release()
		return
	}
	if !f.pooled {
		return
	}
	ReleaseStreamBlock(f.Data)
	f.pooled = false
	f.Data = nil
}

// Detach edits a copy of the frame. The original owner might still be in
// recovery, so do not return either kind of borrowed storage here.
func (f *StreamFrame) Detach() {
	if f.pooled || f.chunk != nil {
		f.chunk = nil
		f.Data = append([]byte(nil), f.Data...)
		f.pooled = false
	}
}

// CopyStreamBlock copies at most one block for ordered receive data or
// an outstanding STREAM frame. A caller with a larger payload consumes
// the returned length and submits the remaining bytes separately.
func CopyStreamBlock(data []byte) []byte {
	if len(data) <= ethernetBlockSize {
		b := smallStreamBlock(len(data))
		copy(b, data)
		return b
	}
	if len(data) <= streamBlockSize {
		return packetbuf.CopyPath(data)
	}
	return packetbuf.Copy(data[:min(len(data), largeStreamBlockSize)])
}

// ReleaseStreamBlock returns an exclusively owned block. Its length may
// have changed, but the caller must preserve the base and capacity.
func ReleaseStreamBlock(p []byte) {
	switch cap(p) {
	case minimumPathBlockSize:
		minimumPathBlocks.Put((*[minimumPathBlockSize]byte)(p[:minimumPathBlockSize]))
	case ethernetBlockSize:
		ethernetBlocks.Put((*[ethernetBlockSize]byte)(p[:ethernetBlockSize]))
	case streamBlockSize:
		packetbuf.PutPath((*[streamBlockSize]byte)(p[:streamBlockSize]))
	case largeStreamBlockSize:
		packetbuf.Put((*[largeStreamBlockSize]byte)(p[:largeStreamBlockSize]))
	}
}

// StreamBlockRoom returns the capacity of a pooled send block for a
// payload. Keep payload sizing and the allocator's size classes together.
func StreamBlockRoom(n int) int {
	switch {
	case n < 512, n > largeStreamBlockSize:
		return n
	case n <= minimumPathBlockSize:
		return minimumPathBlockSize
	case n <= ethernetBlockSize:
		return ethernetBlockSize
	case n <= streamBlockSize:
		return streamBlockSize
	default:
		return largeStreamBlockSize
	}
}
