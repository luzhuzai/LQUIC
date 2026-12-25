// Package packetbuf shares spare storage across the QUIC stream, packet,
// and UDP queues. No live buffer may be shared by two owners.
package packetbuf

import "sync"

const Size = 4096

// A full batch of jumbo payloads costs 64 KiB. Holding the peak
// burst through a wall-clock sampling interval can retain hundreds
// of collections worth of idle capacity. Age these blocks with the heap.
var large = sync.Pool{New: func() any { return new([Size]byte) }}

// Get transfers exclusive ownership of a zeroed large block to the caller.
func Get() *[Size]byte {
	b := large.Get().(*[Size]byte)
	clear(b[:])
	return b
}

// Copy returns an owned block initialized from src. Never return stale
// bytes in the spare capacity, even after a previous owner truncated a
// STREAM for reset. Overwrite the payload once, then clear only the tail.
func Copy(src []byte) []byte {
	b := large.Get().(*[Size]byte)
	n := len(src)
	copy(b[:n], src)
	clear(b[n:])
	return b[:n]
}

// CopyParts joins two adjacent receive fragments. Only the tail past the
// complete datagram needs clearing, even when the first fragment is short.
func CopyParts(head, tail []byte) []byte {
	b := large.Get().(*[Size]byte)
	n := len(head) + len(tail)
	copy(b[:len(head)], head)
	copy(b[len(head):n], tail)
	clear(b[n:])
	return b[:n]
}

// Put relinquishes the entire block after all readers have finished.
// All acquisition paths initialize every byte.
func Put(b *[Size]byte) { large.Put(b) }

// OutputTarget returns a recycled buffer for a packet of exactly size
// bytes. The builder must overwrite the complete prefix before publication.
// The unused capacity is initialized even when packet assembly is in-place.
func OutputTarget(size int) []byte {
	// On short packets an aligned full clear costs less than clearing a
	// long unaligned tail. Keep ACKs on the ordinary acquisition path.
	if size < PathSize/2 {
		return GetPath()[:0]
	}
	var dst []byte
	if size <= PathSize {
		dst = path.get()[:]
	} else {
		dst = large.Get().(*[Size]byte)[:]
	}
	clear(dst[size:])
	return dst[:0]
}
