package load

import (
	"sync/atomic"
	"testing"
	"time"
)

func TestHistogramBounds(t *testing.T) {
	for _, us := range []int64{0, 1, 511, 512, 768, 1023, 1024, 1025, 1026, 1535, 2047, 2048, 2049, 8191, 500000, 60000000} {
		var h histogram
		h.add(us * 1000)
		v := h.quantile(1, 990).Microseconds()
		if v < us || v > us+max(1, us/512) {
			t.Fatal(us, v)
		}
	}
}
func TestRunSamples(t *testing.T) {
	t.Setenv("SAMPLES", "1")
	_, r := run(4, 81, 10000, 0, func(_ int, first *time.Time) error { *first = time.Now(); return nil }, true)
	if r.Count != 81 || len(r.samples) != 81 {
		t.Fatal(r.Count, len(r.samples))
	}
	seen := make(map[int64]bool)
	for _, s := range r.samples {
		if seen[s.Planned] || s.Start < s.Planned || s.First < s.Start || s.End < s.First {
			t.Fatal(s)
		}
		seen[s.Planned] = true
	}
}

func TestSlowWorkerDoesNotOwnFutureArrivals(t *testing.T) {
	t.Setenv("SAMPLES", "1")
	var calls atomic.Int32
	release := make(chan struct{})
	_, r := run(2, 8, 2000, 0, func(int, *time.Time) error {
		switch calls.Add(1) {
		case 1:
			select {
			case <-release:
			case <-time.After(2 * time.Second):
				t.Error("idle worker did not pick up scheduled arrivals")
			}
		case 8:
			close(release)
		}
		return nil
	}, true)
	if r.Count != 8 {
		t.Fatal(r.Count)
	}
}
