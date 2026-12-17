package transport

import (
	"bytes"
	"errors"
	"math/bits"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// RFC 9000 §7.5 allows endpoints to bound CRYPTO buffering. Each encryption
// level keeps one copy of received bytes, including previously delivered bytes
// needed to validate overlapping retransmissions. A sparse two-level index
// avoids allocating the holes preceding a high offset. The worst case is
// 16 MiB of data, 2 MiB of bitmaps and 129 KiB of pointers on 64-bit hosts.
// discardLevelLocked drops the root pointer with the corresponding keys.
const (
	maxCryptoEnd    = 16 << 20
	cryptoBlockSize = 1024
	cryptoPageSize  = 128 * cryptoBlockSize
)

type cryptoIndex [maxCryptoEnd / cryptoPageSize]*cryptoPage
type cryptoPage [cryptoPageSize / cryptoBlockSize]*cryptoBlock
type cryptoBlock struct {
	data    [cryptoBlockSize]byte
	present [cryptoBlockSize / 64]uint64
}

var errCryptoConflict = errors.New("transport: conflicting overlapping CRYPTO data")

func (r *cryptoRx) block(offset uint64, create bool) *cryptoBlock {
	if r.pages == nil {
		if !create {
			return nil
		}
		r.pages = new(cryptoIndex)
	}
	page := &r.pages[offset/cryptoPageSize]
	if *page == nil {
		if !create {
			return nil
		}
		*page = new(cryptoPage)
	}
	b := &(*page)[offset%cryptoPageSize/cryptoBlockSize]
	if *b == nil && create {
		*b = new(cryptoBlock)
	}
	return *b
}

// cryptoMask returns a mask of the half-open interval [lo, hi) in a 64-bit
// bitmap word. Shifting a uint64 by 64 is defined in Go.
func cryptoMask(lo, hi int) uint64 { return (uint64(1) << hi) - (uint64(1) << lo) }

func (b *cryptoBlock) matches(pos int, data []byte) bool {
	for len(data) > 0 {
		lo := pos % 64
		n := min(64-lo, len(data))
		mask := cryptoMask(lo, lo+n)
		overlap := b.present[pos/64] & mask
		if overlap == mask {
			if !bytes.Equal(b.data[pos:pos+n], data[:n]) {
				return false
			}
		} else {
			for m := overlap; m != 0; m &= m - 1 {
				i := bits.TrailingZeros64(m) - lo
				if b.data[pos+i] != data[i] {
					return false
				}
			}
		}
		data = data[n:]
		pos += n
	}
	return true
}

func (b *cryptoBlock) store(pos int, data []byte) {
	copy(b.data[pos:], data)
	for end := pos + len(data); pos < end; {
		lo := pos % 64
		n := min(64-lo, end-pos)
		b.present[pos/64] |= cryptoMask(lo, lo+n)
		pos += n
	}
}

// contiguous advances over whole bitmap words, stopping at the first gap.
func (r *cryptoRx) contiguous(at uint64) uint64 {
	for at < r.highest {
		b := r.block(at, false)
		if b == nil {
			return at
		}
		i := at % cryptoBlockSize / 64
		word := b.present[i] | ((uint64(1) << (at % 64)) - 1)
		at -= at % 64
		for {
			if ^word != 0 {
				return at + uint64(bits.TrailingZeros64(^word))
			}
			at += 64
			i++
			if i == uint64(len(b.present)) {
				break
			}
			word = b.present[i]
		}
	}
	return at
}

// receive is called under the connection lock. It returns only newly
// contiguous data. tlsquic.HandleCrypto copies the result synchronously.
func (r *cryptoRx) receive(off uint64, data []byte) ([]byte, error) {
	if off > wire.MaxVarInt-uint64(len(data)) {
		return nil, wire.ErrValueRange
	}
	end := off + uint64(len(data))
	if end > maxCryptoEnd {
		return nil, errCryptoBuffer
	}
	if len(data) == 0 {
		return nil, nil
	}
	// Validate all overlaps before committing even a single missing byte.
	for pos := off; pos < min(end, r.highest); {
		inBlock := pos % cryptoBlockSize
		n := min(cryptoBlockSize-inBlock, min(end, r.highest)-pos)
		if b := r.block(pos, false); b != nil && !b.matches(int(inBlock), data[pos-off:pos-off+n]) {
			return nil, errCryptoConflict
		}
		pos += n
	}
	start := r.next
	if end <= start {
		return nil, nil
	}
	for pos := max(off, start); pos < end; {
		inBlock := pos % cryptoBlockSize
		n := min(cryptoBlockSize-inBlock, end-pos)
		r.block(pos, true).store(int(inBlock), data[pos-off:pos-off+n])
		pos += n
	}
	r.highest = max(r.highest, end)
	if off > start {
		return nil, nil
	}
	r.next = r.contiguous(end)
	if r.next == end {
		return data[start-off:], nil
	}

	// A gap was filled. Allocate exactly once for the entire released range.
	out := make([]byte, r.next-start)
	for pos := start; pos < r.next; {
		b := r.block(pos, false)
		pos += uint64(copy(out[pos-start:], b.data[pos%cryptoBlockSize:]))
	}
	return out, nil
}
