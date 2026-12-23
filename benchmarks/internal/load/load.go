// Package load drives identical closed-loop or scheduled request traces.
package load

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"math/bits"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Sample records monotonic nanoseconds since the start of the round.
// First is the time of final response headers, or zero for raw echo.
type Sample struct{ Planned, Start, First, End int64 }
type Request func(worker int, first *time.Time) error

// Resolution is 1 us through 1024 us, then at least 512 buckets per
// doubling. Storing all observations is opt-in and separate from timing.
const (
	histogramBuckets = 1024 + 21*512
	bucketsPerPage   = 128
)

// Each worker owns its counters. Indexing stays constant time even when a
// single outlier lands far from the rest of the samples. Empty pages cost
// one pointer and each occupied page holds 1 KiB of exact counters.
type histogram [histogramBuckets / bucketsPerPage]*[bucketsPerPage]uint64

func (h *histogram) add(ns int64) {
	if ns < 0 {
		panic("nonmonotonic sample")
	}
	i := (uint64(ns) + 999) / 1000
	if i > 1023 {
		// Shift a zero-based offset so that exact bucket ceilings round to themselves.
		i--
		shift := bits.Len64(i) - 10
		i >>= shift
		i += 1 + uint64(shift)*512
		if i >= histogramBuckets {
			panic("sample exceeds histogram range")
		}
	}
	page := &h[i/bucketsPerPage]
	if *page == nil {
		*page = new([bucketsPerPage]uint64)
	}
	(*page)[i%bucketsPerPage]++
}

func (h *histogram) merge(other *histogram) {
	for i, src := range other {
		if src == nil {
			continue
		}
		dst := h[i]
		if dst == nil {
			// Keep worker counters independent after aggregation.
			dst = new([bucketsPerPage]uint64)
			*dst = *src
			h[i] = dst
			continue
		}
		for j, n := range src {
			dst[j] += n
		}
	}
}

// Both quantile lookup and CSV output must visit occupied buckets in order.
func (h *histogram) nonzero(yield func(int, uint64) bool) {
	for i, page := range h {
		if page == nil {
			continue
		}
		for j, n := range page {
			if n != 0 && !yield(i*bucketsPerPage+j, n) {
				return
			}
		}
	}
}

func bound(i int) time.Duration {
	shift := max(0, (i-513)/512)
	return time.Duration((int64(i-shift*512) << shift)) * time.Microsecond
}
func (h *histogram) quantile(n, p int) time.Duration {
	left := (int64(n)*int64(p) + 999) / 1000
	if left <= 0 {
		return 0
	}
	for i, count := range h.nonzero {
		left -= int64(count)
		if left <= 0 {
			return bound(i)
		}
	}
	panic("missing observations")
}

type Result struct {
	WorkerCounts                    []int
	Count                           int
	headers, internal, total, delay histogram
	hasHeaders                      bool
	maxLag                          int64
	early, late, xy                 float64
	samples                         []Sample
}

func (r *Result) add(s Sample, i, n int) {
	r.Count++
	r.total.add(s.End - s.Planned)
	r.internal.add(s.End - s.Start)
	if s.First != 0 {
		r.hasHeaders = true
		r.headers.add(s.First - s.Planned)
	}
	lag := s.Start - s.Planned
	r.delay.add(lag)
	r.maxLag = max(r.maxLag, lag)
	r.xy += (float64(i) - float64(n-1)*.5) * float64(lag)
	if i < n/4 {
		r.early += float64(lag)
	}
	if i >= n-n/4 {
		r.late += float64(lag)
	}
}
func (r *Result) merge(other *Result) {
	r.Count += other.Count
	r.hasHeaders = r.hasHeaders || other.hasHeaders
	r.early += other.early
	r.late += other.late
	r.xy += other.xy
	r.maxLag = max(r.maxLag, other.maxLag)
	r.total.merge(&other.total)
	r.internal.merge(&other.internal)
	r.headers.merge(&other.headers)
	r.delay.merge(&other.delay)
	r.samples = append(r.samples, other.samples...)
}

func seconds(name string) time.Duration {
	v, _ := strconv.Atoi(os.Getenv(name))
	return time.Duration(v) * time.Second
}

// Workers own disjoint observations. Open-loop requests share a single
// scheduled sequence. A slow request occupies one worker without stalling
// all future requests assigned to that worker by a static partition.
func run(workers, n, rate int, duration time.Duration, do Request, record bool) (time.Duration, *Result) {
	timed := rate == 0 && duration > 0
	if !timed && n < 1 || workers < 1 || rate < 0 {
		panic("invalid load")
	}
	save := record && os.Getenv("SAMPLES") != ""
	var stats []Result
	if record {
		stats = make([]Result, workers)
	}
	var before, after runtime.MemStats
	var cpu time.Duration
	if record {
		runtime.ReadMemStats(&before)
		cpu = ProcessCPU()
	}
	var sequence atomic.Int64
	start := time.Now()
	var wg sync.WaitGroup
	for j := range workers {
		wg.Go(func() {
			var timer *slotTimer
			if rate > 0 {
				timer = newSlotTimer()
				defer timer.stop()
			}
			for slot := j; ; slot += workers {
				i := slot
				if rate > 0 {
					i = int(sequence.Add(1) - 1)
				}
				if !timed && i >= n {
					break
				}
				var s Sample
				if rate > 0 {
					s.Planned = int64(i) * int64(time.Second) / int64(rate)
					due := start.Add(time.Duration(s.Planned))
					for remaining := time.Until(due); remaining > 0; remaining = time.Until(due) {
						timer.wait(remaining)
					}
				}
				s.Start = time.Since(start).Nanoseconds()
				if timed && time.Duration(s.Start) >= duration {
					break
				}
				if rate == 0 {
					s.Planned = s.Start
				}
				var first time.Time
				if err := do(j, &first); err != nil {
					panic(fmt.Errorf("request %d: %w", i, err))
				}
				if !record {
					continue
				}
				s.End = time.Since(start).Nanoseconds()
				if !first.IsZero() {
					s.First = first.Sub(start).Nanoseconds()
				}
				stats[j].add(s, i, n)
				if save {
					stats[j].samples = append(stats[j].samples, s)
				}
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	if !record {
		return elapsed, nil
	}
	cpu = ProcessCPU() - cpu
	runtime.ReadMemStats(&after)
	result := &stats[0]
	result.WorkerCounts = make([]int, len(stats))
	for i := range stats {
		result.WorkerCounts[i] = stats[i].Count
	}
	for i := 1; i < len(stats); i++ {
		result.merge(&stats[i])
	}
	count := uint64(result.Count)
	if count == 0 {
		panic("empty measurement")
	}
	fmt.Printf("cpu_s=%.6f gc_pause_ns=%d alloc_B=%d allocs=%d gc=%d ", cpu.Seconds(), after.PauseTotalNs-before.PauseTotalNs, (after.TotalAlloc-before.TotalAlloc)/count, (after.Mallocs-before.Mallocs)/count, after.NumGC-before.NumGC)
	return elapsed, result
}

func Warm(workers, n, rate int, do Request) {
	d := seconds("WARM_SECONDS")
	if n > 0 || d > 0 {
		run(workers, n, rate, d, do, false)
	}
}
func Measure(workers, n, rate int, do Request) (time.Duration, *Result) {
	return run(workers, n, rate, seconds("SECONDS_RUN"), do, true)
}
func write(path string, save func(*bufio.Writer)) {
	f, err := os.Create(path)
	if err != nil {
		panic(err)
	}
	b := bufio.NewWriter(f)
	save(b)
	if err = b.Flush(); err != nil {
		panic(err)
	}
	if err = f.Close(); err != nil {
		panic(err)
	}
}
func Report(elapsed time.Duration, r *Result) {
	n := r.Count
	if path := os.Getenv("SAMPLES"); path != "" {
		write(path, func(w *bufio.Writer) {
			for i := range r.samples {
				if err := binary.Write(w, binary.LittleEndian, &r.samples[i]); err != nil {
					panic(err)
				}
			}
		})
	}
	if path := os.Getenv("HISTOGRAM"); path != "" {
		write(path, func(w *bufio.Writer) {
			fmt.Fprintln(w, "upper_us,count")
			for i, count := range r.total.nonzero {
				fmt.Fprintf(w, "%d,%d\n", bound(i).Microseconds(), count)
			}
		})
	}
	xx := float64(n) * (float64(n)*float64(n) - 1) / 12
	fmt.Printf("lag_slope_ns_req=%.4f start_max=%v start_p99=%v lag_change_ns=%.0f ", r.xy/max(1, xx), time.Duration(r.maxLag), r.delay.quantile(n, 990), (r.late-r.early)/float64(max(1, n/4)))
	if r.hasHeaders {
		fmt.Printf("headers_p99=%v ", r.headers.quantile(n, 990))
	}
	fmt.Printf("internal_p99=%v completed=%d elapsed=%v req/s=%.2f p50=%v p95=%v p99=%v p999=%v\n", r.internal.quantile(n, 990), n, elapsed, float64(n)/elapsed.Seconds(), r.total.quantile(n, 500), r.total.quantile(n, 950), r.total.quantile(n, 990), r.total.quantile(n, 999))
}
