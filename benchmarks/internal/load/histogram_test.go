package load

import (
	"math"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

func TestHistogramMatchesDenseAfterMerge(t *testing.T) {
	// Use the published bucket ceilings as a dense oracle, independent
	// of how the recorder maps nanoseconds to a page and slot.
	var workers [16]histogram
	var dense [1024 + 21*512]uint64
	rng := rand.New(rand.NewSource(9369))
	const n = 1_000_000
	for j := range n {
		index := j % len(dense)
		ns := int64(bound(index))
		if j >= len(dense) {
			ns = rng.Int63n(int64(bound(len(dense)-1)) + 1)
			index = sort.Search(len(dense), func(i int) bool { return int64(bound(i)) >= ns })
		}
		workers[j%len(workers)].add(ns)
		dense[index]++
	}
	var h histogram
	for i := range workers {
		h.merge(&workers[i])
	}
	next := 0
	for i, count := range h.nonzero {
		if i != next || count != dense[i] {
			t.Fatalf("bucket %d count %d, want bucket %d count %d", i, count, next, dense[next])
		}
		next++
	}
	if next != len(dense) {
		t.Fatalf("visited %d of %d buckets", next, len(dense))
	}
	for _, p := range []int{1, 500, 950, 990, 999, 1000} {
		rank := uint64((n*p + 999) / 1000)
		var total uint64
		for i, count := range dense {
			total += count
			if total >= rank {
				if got := h.quantile(n, p); got != bound(i) {
					t.Fatalf("quantile %d = %v, want %v", p, got, bound(i))
				}
				break
			}
		}
	}
}

func TestHistogramSparsePages(t *testing.T) {
	var h, other histogram
	last := int64(bound(histogramBuckets - 1))
	h.add(0)
	other.add(last)
	other.add(last - 1)
	other.add(1)
	h.merge(&other)
	h.add(last)
	other.add(last)
	other.add(last)
	pages := 0
	for _, p := range &h {
		if p != nil {
			pages++
		}
	}
	if pages != 2 {
		t.Fatalf("one outlier should allocate only one extra page, got %d pages", pages)
	}
	want := map[int]uint64{0: 1, 1: 1, histogramBuckets - 1: 3}
	for i, n := range h.nonzero {
		if n != want[i] {
			t.Fatalf("unexpected bucket %d count %d", i, n)
		}
		delete(want, i)
	}
	if len(want) != 0 {
		t.Fatalf("missing buckets %v", want)
	}
	if got := testing.AllocsPerRun(500, func() { h.add(last); h.add(0) }); got != 0 {
		t.Fatalf("recording in existing pages allocated %v", got)
	}
}

func TestHistogramRejectsBadSamples(t *testing.T) {
	var h histogram
	for _, tc := range []struct {
		ns  int64
		msg string
	}{
		{-1, "nonmonotonic sample"},
		{int64(bound(histogramBuckets-1)) + 1, "sample exceeds histogram range"},
		{math.MaxInt64, "sample exceeds histogram range"},
	} {
		func() {
			defer func() {
				if msg := recover(); msg != tc.msg {
					t.Fatalf("add(%d) panic %v, want %s", tc.ns, msg, tc.msg)
				}
			}()
			h.add(tc.ns)
		}()
	}
	defer func() {
		if msg := recover(); msg != "missing observations" {
			t.Fatalf("missing observations panic = %v", msg)
		}
	}()
	h.quantile(1, 990)
}

func TestHistogramReportSortedAfterMerge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "combined.csv")
	t.Setenv("SAMPLES", "")
	t.Setenv("HISTOGRAM", path)
	var a, b Result
	a.add(Sample{End: 1025000}, 0, 4)
	a.add(Sample{End: 127999}, 1, 4)
	b.add(Sample{End: 1026000}, 2, 4)
	b.add(Sample{End: 128001}, 3, 4)
	a.merge(&b)
	Report(time.Second, &a)
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const want = "upper_us,count\n128,1\n129,1\n1026,2\n"
	if string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func BenchmarkHistogram(b *testing.B) {
	b.Run("Add", func(b *testing.B) {
		var h histogram
		times := [...]int64{0, 30_000, 246_000, 255_500, 799_000, 908_100, 1_900_111, 15_000_000}
		for _, ns := range times {
			h.add(ns)
		}
		i := 0
		b.ReportAllocs()
		for b.Loop() {
			h.add(times[i&7])
			i++
		}
	})
	b.Run("Record", func(b *testing.B) {
		var r Result
		sample := Sample{Start: 1000, First: 180_000, End: 250_000}
		r.add(sample, 0, 1)
		b.ReportAllocs()
		for b.Loop() {
			r.add(sample, 0, 1)
		}
	})
	b.Run("Merge16", func(b *testing.B) { benchmarkMerge(b, 16) })
}

// Match run's variable worker count and include all per-worker statistics.
func benchmarkMerge(b *testing.B, count int) {
	b.ReportAllocs()
	for b.Loop() {
		workers := make([]Result, count)
		for i := range workers {
			workers[i].add(Sample{Start: 1000, First: 180_000, End: 250_000}, i, len(workers))
			workers[i].add(Sample{Start: 1000, First: 310_000, End: 1_800_000}, i, len(workers))
		}
		for i := 1; i < len(workers); i++ {
			workers[0].merge(&workers[i])
		}
		if workers[0].total.quantile(count*2, 990) != 1_800*time.Microsecond {
			b.Fatal("quantile changed")
		}
	}
}
