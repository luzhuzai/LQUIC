package main

import (
	"runtime"
	"sort"
	"strconv"
	"time"
)

type pauseSpan struct{ start, end int64 }

type gcHistory struct {
	knownFrom int64
	pauses    []pauseSpan
}

// PauseEnd is wall time, while request timestamps use a monotonic clock.
// Discard inconsistent histories. PauseNs sums multiple stops in a GC
// cycle, so treating them as one interval at its end is an approximation.
func pauseHistory(start, end int64, elapsed time.Duration, cycles uint32, stats *runtime.MemStats) *gcHistory {
	if end < start || (time.Duration(end-start)-elapsed).Abs() > time.Millisecond {
		return nil
	}
	size := uint32(len(stats.PauseEnd))
	count := min(cycles, size)
	h := &gcHistory{pauses: make([]pauseSpan, count)}
	for i := range count {
		j := (stats.NumGC - count + i) % size
		until := int64(stats.PauseEnd[j])
		if until <= 0 || until > end || stats.PauseNs[j] > uint64(until) {
			return nil
		}
		p := pauseSpan{end: until - start}
		p.start = p.end - int64(stats.PauseNs[j])
		if i > 0 && p.start < h.pauses[i-1].end {
			return nil
		}
		h.pauses[i] = p
	}
	if cycles > size {
		h.knownFrom = h.pauses[0].start
	}
	return h
}

func (h *gcHistory) overlap(t0, t9 int64) string {
	if h == nil || t0 < h.knownFrom {
		return ""
	}
	first := sort.Search(len(h.pauses), func(i int) bool { return h.pauses[i].end > t0 })
	var ns int64
	for _, p := range h.pauses[first:] {
		if p.start >= t9 {
			break
		}
		ns += min(t9, p.end) - max(t0, p.start)
	}
	return strconv.FormatInt(ns, 10)
}
