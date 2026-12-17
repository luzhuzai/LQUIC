package main

import (
	"math/bits"
	"time"
)

// Fixed-size histogram with 32 subdivisions per power of two. Returned
// percentiles are inclusive bucket upper bounds, less than 3.125% high.
type histogram [64 * 64]uint64

func (h *histogram) add(d time.Duration) {
	n := uint64(d)
	shift := max(0, bits.Len64(n)-6)
	h[64*shift+int(n>>shift)]++
}

func (h *histogram) percentile(n, percent uint64) time.Duration {
	if n == 0 {
		return 0
	}
	target := (n*percent + 99) / 100
	var count uint64
	for i, total := range h {
		count += total
		if count >= target {
			return time.Duration((uint64(i%64)+1)<<(i/64) - 1)
		}
	}
	panic("inconsistent histogram count")
}
