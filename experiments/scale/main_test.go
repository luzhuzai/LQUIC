package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestPreflightAndGuards(t *testing.T) {
	for _, b := range []budget{{SoftFDLimit: 100, RequiredFDs: 101}, {SoftFDLimit: 1000, RequiredFDs: 100, EphemeralPorts: 10}} {
		if b.check() == nil {
			t.Fatalf("accepted %+v", b)
		}
	}
	c := defaults()
	if c.Connections > 8 {
		t.Fatal("large default")
	}
	c.Connections = 10000
	if err := c.validate(); err != nil {
		t.Fatal(err)
	}
	c.Connections++
	if c.validate() == nil {
		t.Fatal("accepted excessively large request")
	}
	for _, d := range []delta{{Goroutines: 3}, {Sockets: 1}, {FDs: 3}, {LiveHeap: 33 << 20}} {
		if d.recovered(c) {
			t.Fatalf("missed residual growth: %+v", d)
		}
	}
}

func TestPercentiles(t *testing.T) {
	var h histogram
	for _, d := range []time.Duration{1, 31, 63, 64, 65, time.Millisecond, 15 * time.Second, time.Hour} {
		h.add(d)
		got := h.percentile(1, 99)
		if got < d || got > d+d/32 {
			t.Fatalf("bucket cutoff %v for %v", got, d)
		}
		h = histogram{}
	}
	for i := 1; i <= 100; i++ {
		h.add(time.Duration(i))
	}
	if h.percentile(100, 50) != 50 || h.percentile(100, 99) != 99 {
		t.Fatal("wrong percentiles")
	}
}

func TestSmallLoopback(t *testing.T) {
	for _, impl := range []string{"lquic", "quic-go"} {
		t.Run(impl, func(t *testing.T) {
			c := defaults()
			c.Impl = impl
			if impl == "lquic" {
				c.PacketWorkers = 2
			}
			c.Cycles = 2
			c.Connections, c.Workers = 2, 2
			c.Duration, c.Warm, c.Pause = 15*time.Millisecond, 10*time.Millisecond, 5*time.Millisecond
			var out bytes.Buffer
			if err := run(t.Context(), c, &out); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			seen := map[string]int{}
			d := json.NewDecoder(&out)
			for {
				var r report
				err := d.Decode(&r)
				if err == io.EOF {
					break
				}
				if err != nil {
					t.Fatal(err)
				}
				seen[r.Phase]++
				if r.Phase == "measure" && (r.WorkerQueueDrops != nil) != (impl == "lquic") {
					t.Fatalf("unexpected packet worker counters for %s: %+v", impl, r)
				}
				if r.Phase == "measure" && (r.Connections != 2 || r.Verified < 2 || r.Verified%2 != 0 || r.Elapsed < c.Duration || r.P50 <= 0 || r.P99 < r.P50) {
					t.Fatalf("invalid measurement %+v", r)
				}
				if r.Phase == "closed" && !r.Delta.recovered(c) {
					t.Fatalf("did not recover: %+v", r.Delta)
				}
			}
			if seen["complete"] != 1 || seen["measure"] != 2 || seen["closed"] != 2 {
				t.Fatal(seen)
			}
		})
	}
}

func TestInterruptedRun(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	var out bytes.Buffer
	if err := run(ctx, defaults(), &out); err == nil || !bytes.Contains(out.Bytes(), []byte(`"Phase":"failure"`)) || bytes.Contains(out.Bytes(), []byte(`"Phase":"complete"`)) {
		t.Fatalf("cancellation incorrectly reported: err=%v output=%s", err, out.String())
	}
}

func TestFailureHeapCreatedOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "last.heap")
	if err := writeFailureHeap(path); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(before, []byte{0x1f, 0x8b}) {
		t.Fatalf("expected compressed profile, got %d bytes and %v", len(before), err)
	}
	if err := writeFailureHeap(path); err == nil {
		t.Fatal("overwrote a prior profile")
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(after, before) {
		t.Fatalf("profile changed: %v", err)
	}
}
