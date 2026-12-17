package main

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
)

type sampleKey struct{}

type counters struct {
	lockNS, maxReady, emptyFIN, pacing atomic.Int64
}

type sample struct {
	at             [10]atomic.Int64
	id             atomic.Uint64
	client, server counters
}

type result struct {
	settings
	epoch            time.Time
	samples          []sample
	streams          []atomic.Pointer[sample]
	invalid          atomic.Bool
	elapsed, cpu     time.Duration
	pause, allocated uint64
	gc               uint32
	history          *gcHistory
}

func newResult(c settings) *result {
	return &result{settings: c, epoch: time.Now(), samples: make([]sample, c.n), streams: make([]atomic.Pointer[sample], c.n)}
}

// Only client-initiated bidi streams carry requests here. The Opened event
// binds the scheduled slot to its stream, even when concurrent workers open
// in a different order. Callbacks must never wait on a connection or do I/O.
func (r *result) trace(client bool) func(lquic.StreamEvent) {
	return func(e lquic.StreamEvent) {
		idx := e.StreamID / 4
		if e.StreamID%4 != 0 || idx < uint64(r.warm) || idx >= uint64(r.warm+r.n) {
			return
		}
		entry := &r.streams[idx-uint64(r.warm)]
		if client && e.Kind == lquic.StreamOpened {
			if e.Context == nil {
				r.invalid.Store(true)
				return
			}
			s, ok := e.Context.Value(sampleKey{}).(*sample)
			if !ok || !entry.CompareAndSwap(nil, s) || !s.id.CompareAndSwap(0, e.StreamID) {
				r.invalid.Store(true)
				return
			}
		}
		s := entry.Load()
		if s == nil || e.At.IsZero() {
			r.invalid.Store(true)
			return
		}
		c := &s.server
		if client {
			c = &s.client
		}
		c.lockNS.Add(e.LockWait.Nanoseconds())
		var point int
		switch e.Kind {
		case lquic.StreamOpened:
			if client {
				point = 2
			}
		case lquic.StreamQueued:
			for old := c.maxReady.Load(); old < int64(e.ReadyDepth); old = c.maxReady.Load() {
				if c.maxReady.CompareAndSwap(old, int64(e.ReadyDepth)) {
					break
				}
			}
			if client {
				point = 3
			}
		case lquic.StreamSent:
			if e.EmptyFIN {
				c.emptyFIN.Add(1)
			}
			point = 7
			if client {
				point = 4
			}
		case lquic.StreamReceived:
			point = 5
			if client {
				point = 8
			}
		case lquic.StreamHandlerDone:
			point = 6
		case lquic.StreamPacingBlocked:
			c.pacing.Add(1)
		}
		if point != 0 {
			s.at[point].CompareAndSwap(0, e.At.Sub(r.epoch).Nanoseconds())
		}
	}
}

// A receiver can run before the sender returns from its socket write, and a
// handler can send before returning. Preserve the observed signed deltas.
func (r *result) check() error {
	limit := time.Now().Add(time.Second)
	for i := range r.samples {
		s := &r.samples[i]
		for j := range s.at {
			for s.at[j].Load() == 0 && (j == 4 || j == 6 || j == 7) && time.Now().Before(limit) {
				time.Sleep(time.Millisecond)
			}
			if s.at[j].Load() == 0 {
				return fmt.Errorf("request %d missing T%d", i, j)
			}
		}
		if s.at[1].Load() < s.at[0].Load() || s.at[9].Load() < s.at[1].Load() {
			return fmt.Errorf("request %d violates schedule", i)
		}
	}
	if r.invalid.Load() {
		return errors.New("unmatched or duplicate stream event")
	}
	return nil
}

func (r *result) save(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	out := csv.NewWriter(f)
	header := []string{"request", "stream_id"}
	for i := range 10 {
		header = append(header, fmt.Sprintf("t%d_ns", i))
	}
	for _, side := range []string{"client_", "server_"} {
		header = append(header, side+"lock_ns", side+"max_ready", side+"empty_fin", side+"pacing_blocked")
	}
	header = append(header, "gc_overlap_ns")
	_ = out.Write(header)
	row := make([]string, len(header))
	base := r.samples[0].at[0].Load()
	for i := range r.samples {
		s := &r.samples[i]
		row[0], row[1] = strconv.Itoa(i), strconv.FormatUint(s.id.Load(), 10)
		for j := range s.at {
			row[j+2] = strconv.FormatInt(s.at[j].Load()-base, 10)
		}
		for j, c := range []*counters{&s.client, &s.server} {
			for k, n := range [...]int64{c.lockNS.Load(), c.maxReady.Load(), c.emptyFIN.Load(), c.pacing.Load()} {
				row[12+j*4+k] = strconv.FormatInt(n, 10)
			}
		}
		row[len(row)-1] = r.history.overlap(s.at[0].Load()-base, s.at[9].Load()-base)
		_ = out.Write(row)
	}
	out.Flush()
	return errors.Join(out.Error(), f.Close())
}

func (r *result) report(w io.Writer) {
	fmt.Fprintf(w, "n=%d warm=%d rate=%d workers=%d size=%d spin=%v completed_per_s=%.1f gc=%d gc_pause_ns=%d alloc_B_per_req=%d",
		r.n, r.warm, r.rate, r.workers, r.size, r.spin, float64(r.n)/r.elapsed.Seconds(), r.gc, r.pause, r.allocated/uint64(r.n))
	if r.cpu > 0 {
		fmt.Fprintf(w, " cpu_us_per_req=%.3f", float64(r.cpu)/1e3/float64(r.n))
	}
	fmt.Fprintln(w)
	var late int
	times := make([]int64, r.n)
	for _, segment := range [][2]int{{0, 1}, {1, 2}, {2, 3}, {3, 4}, {4, 5}, {5, 6}, {6, 7}, {7, 8}, {8, 9}, {1, 9}, {0, 9}} {
		from, to := segment[0], segment[1]
		for i := range r.samples {
			s := &r.samples[i]
			times[i] = s.at[to].Load() - s.at[from].Load()
			if to == 1 && times[i] >= (int64(time.Second)+int64(r.rate)-1)/int64(r.rate) {
				late++
			}
		}
		slices.Sort(times)
		fmt.Fprintf(w, "T%d-T%d p50_us=%.3f p95_us=%.3f p99_us=%.3f max_us=%.3f\n", from, to,
			float64(times[(r.n*50-1)/100])/1e3, float64(times[(r.n*95-1)/100])/1e3, float64(times[(r.n*99-1)/100])/1e3, float64(times[r.n-1])/1e3)
	}
	threshold := times[(r.n*99-1)/100]
	var wait, total int64
	for i := range r.samples {
		s := &r.samples[i]
		if elapsed := s.at[9].Load() - s.at[0].Load(); elapsed >= threshold {
			wait += s.at[1].Load() - s.at[0].Load()
			total += elapsed
		}
	}
	fmt.Fprintf(w, "late_slot_pct=%.3f tail_wait_pct=%.3f\n", 100*float64(late)/float64(r.n), 100*float64(wait)/float64(max(total, 1)))
	for _, side := range []string{"client", "server"} {
		var depth, fin, blocked int64
		for i := range r.samples {
			c := &r.samples[i].client
			if side == "server" {
				c = &r.samples[i].server
			}
			times[i] = c.lockNS.Load()
			depth = max(depth, c.maxReady.Load())
			fin += c.emptyFIN.Load()
			blocked += c.pacing.Load()
		}
		slices.Sort(times)
		fmt.Fprintf(w, "%s lock_p99_us=%.3f max_ready=%d empty_fin=%d pacing_blocked=%d\n", side, float64(times[(r.n*99-1)/100])/1e3, depth, fin, blocked)
	}
}
