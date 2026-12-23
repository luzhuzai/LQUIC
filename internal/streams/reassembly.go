package streams

import (
	"bytes"
	"math/bits"
	"sync"
)

// Allocate only blocks touched by incoming bytes. The presence bitmap
// requires one bit per byte, even when every second byte is missing. A
// fragment touches only its own blocks, independent of earlier gaps.
const blockSize = 1024

type receiveBlock struct {
	data    [blockSize]byte
	present [blockSize / 64]uint64
	count   int
	// A nonnegative start represents one contiguous interval. Only a
	// second disjoint interval requires the per-byte presence bitmap.
	start int
}

var receiveBlocks = sync.Pool{New: func() any { return new(receiveBlock) }}

type reassembly map[uint64]*receiveBlock

var smallReassemblies = sync.Pool{New: func() any { return make(reassembly) }}

// maskFor selects n consecutive byte positions in one 64-byte word.
func maskFor(start, n int) uint64 {
	return (^uint64(0) >> (64 - n)) << (start % 64)
}

func (b *receiveBlock) has(i int) bool {
	if b == nil {
		return false
	}
	if b.start >= 0 {
		return i >= b.start && i < b.start+b.count
	}
	return b.present[i/64]&(1<<(i%64)) != 0
}
func (b *receiveBlock) sparse() {
	if b.start < 0 {
		return
	}
	for pos, end := b.start, b.start+b.count; pos < end; {
		n := min(end-pos, 64-pos%64)
		b.present[pos/64] |= maskFor(pos, n)
		pos += n
	}
	b.start = -1
}
func (b *receiveBlock) release() {
	if b.start < 0 {
		clear(b.present[:])
	}
	b.start, b.count = 0, 0
	receiveBlocks.Put(b)
}

// check runs before any mutation. A conflict or insufficient flow control
// must leave even the nonoverlapping parts of the frame uncommitted.
func (r reassembly) check(offset uint64, p []byte) (uint64, error) {
	added := len(p)
	for len(p) > 0 {
		b := r[offset/blockSize]
		pos := int(offset % blockSize)
		n := min(len(p), blockSize-pos)
		if b != nil && b.start >= 0 {
			lo, hi := max(pos, b.start), min(pos+n, b.start+b.count)
			if hi > lo {
				if !bytes.Equal(b.data[lo:hi], p[lo-pos:hi-pos]) {
					return 0, ErrDataConflict
				}
				added -= hi - lo
			}
		} else if b != nil && b.count > 0 {
			for i := 0; i < n; {
				start := pos + i
				length := min(n-i, 64-start%64)
				mask := maskFor(start, length)
				common := b.present[start/64] & mask
				added -= bits.OnesCount64(common)
				if common != 0 && !bytes.Equal(b.data[start:start+length], p[i:i+length]) {
					for common != 0 {
						j := bits.TrailingZeros64(common) - start%64
						if b.data[start+j] != p[i+j] {
							return 0, ErrDataConflict
						}
						common &= common - 1
					}
				}
				i += length
			}
		}
		offset += uint64(n)
		p = p[n:]
	}
	return uint64(added), nil
}

func (r reassembly) put(offset uint64, p []byte) {
	for len(p) > 0 {
		k := offset / blockSize
		b := r[k]
		if b == nil {
			b = receiveBlocks.Get().(*receiveBlock)
			r[k] = b
		}
		pos := int(offset % blockSize)
		n := copy(b.data[pos:], p)
		if b.count == 0 {
			b.start, b.count = pos, n
		} else if b.start >= 0 && pos <= b.start+b.count && pos+n >= b.start {
			lo, hi := min(pos, b.start), max(pos+n, b.start+b.count)
			b.start, b.count = lo, hi-lo
		} else {
			b.sparse()
			for start := pos; start < pos+n; {
				length := min(pos+n-start, 64-start%64)
				mask := maskFor(start, length)
				word := &b.present[start/64]
				b.count += bits.OnesCount64(mask &^ *word)
				*word |= mask
				start += length
			}
		}
		offset += uint64(n)
		p = p[n:]
	}
}

// read drains contiguous bytes only. Empty blocks are freed immediately,
// including partially used blocks at the application read offset.
func (r reassembly) read(offset uint64, p []byte) int {
	written := 0
	for written < len(p) {
		k := offset / blockSize
		b := r[k]
		if b == nil {
			break
		}
		start := int(offset % blockSize)
		end := min(start+min(blockSize, len(p)-written), blockSize)
		pos := start
		if b.start >= 0 && start == b.start {
			pos = min(end, start+b.count)
			b.start = pos
		} else {
			if !b.has(start) {
				break
			}
			b.sparse()
			for pos < end {
				word := &b.present[pos/64]
				n := min(end-pos, bits.TrailingZeros64(^(*word >> (pos % 64))))
				if n == 0 {
					break
				}
				*word &^= maskFor(pos, n)
				pos += n
			}
		}
		n := copy(p[written:], b.data[start:pos])
		b.count -= n
		if b.count == 0 {
			delete(r, k)
			b.release()
		}
		written += n
		offset += uint64(n)
		if pos != blockSize {
			break
		}
	}
	return written
}

// truncate discards [limit, oldLimit). For a sequence of shrinking reliable
// resets, visit only the blocks newly outside the reliable prefix. Sparse
// streams can have enormous offsets, so never walk more than len(r) blocks.
func (r reassembly) truncate(limit, oldLimit uint64) uint64 {
	if limit >= oldLimit || len(r) == 0 {
		return 0
	}
	first, last := limit/blockSize, (oldLimit-1)/blockSize
	var removed int
	if pos := int(limit % blockSize); pos != 0 {
		if b := r[first]; b != nil {
			b.sparse()
			for pos < blockSize {
				word := &b.present[pos/64]
				n := 64 - pos%64
				mask := maskFor(pos, n)
				count := bits.OnesCount64(*word & mask)
				removed += count
				b.count -= count
				*word &^= mask
				pos += n
			}
			if b.count == 0 {
				delete(r, first)
				b.release()
			}
		}
		first++
	}
	if first > last {
		return uint64(removed)
	}
	if last-first < uint64(len(r)) {
		for i := first; i <= last; i++ {
			if b := r[i]; b != nil {
				removed += b.count
				delete(r, i)
				b.release()
			}
		}
	} else {
		for k, b := range r {
			if k >= first {
				removed += b.count
				delete(r, k)
				b.release()
			}
		}
	}
	return uint64(removed)
}
