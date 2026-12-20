// Package packetbuf shares spare storage across the QUIC stream, packet,
// and UDP queues. No live buffer may be shared by two owners.
package packetbuf

import "sync"

const Size = 4096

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

// Put relinquishes the entire block after all readers have finished.
// Only Get and Copy can remove a block and both initialize every byte.
func Put(b *[Size]byte) { large.Put(b) }
