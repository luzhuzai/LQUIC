package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
)

func TestOverloadKeepsOriginalSchedule(t *testing.T) {
	r := newResult(settings{n: 9, workers: 1, rate: 999_997, spin: time.Millisecond})
	calls := 0
	err := r.measure(t.Context(), func(ctx context.Context) (time.Time, error) {
		if calls == 0 {
			time.Sleep(time.Millisecond)
		}
		calls++
		return time.Now(), nil
	})
	if err != nil || calls != r.n {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
	for i := range r.samples {
		s := &r.samples[i]
		due := r.samples[0].at[0].Load() + int64(i)*1e9/int64(r.rate)
		if s.at[0].Load() != due || s.at[1].Load() < due || s.at[9].Load() < s.at[1].Load() {
			t.Fatalf("invalid schedule for request %d", i)
		}
	}
	if r.samples[1].at[0].Load() >= r.samples[0].at[9].Load() {
		t.Fatal("delayed request was rescheduled")
	}
}

func TestWorkerErrorCancelsSchedule(t *testing.T) {
	r := newResult(settings{n: 4, workers: 1, rate: 1})
	want := errors.New("failed validation")
	err := r.measure(t.Context(), func(context.Context) (time.Time, error) { return time.Time{}, want })
	if !errors.Is(err, want) {
		t.Fatalf("expected validation failure, got %v", err)
	}
}

func TestTraceCorrelatesOutOfOrderWorkers(t *testing.T) {
	r := newResult(settings{n: 2, warm: 1, rate: 1000})
	client, server := r.trace(true), r.trace(false)
	for i := range r.samples {
		s := &r.samples[i]
		id := uint64(8 - i*4)
		e := lquic.StreamEvent{StreamID: id, Kind: lquic.StreamOpened, Context: context.WithValue(t.Context(), sampleKey{}, s),
			At: r.epoch.Add(30), LockWait: 2}
		s.at[0].Store(10)
		s.at[1].Store(20)
		s.at[9].Store(100)
		client(e)
		e.Context = nil
		e.Kind, e.At, e.ReadyDepth = lquic.StreamQueued, r.epoch.Add(40), 3
		client(e)
		e.LockWait = 0
		e.Kind, e.At = lquic.StreamPacingBlocked, r.epoch.Add(45)
		client(e)
		e.Kind, e.At = lquic.StreamSent, r.epoch.Add(60)
		client(e)
		e.At = r.epoch.Add(70)
		client(e) // Retransmission must not replace the first successful write.
		e.Kind, e.At = lquic.StreamReceived, r.epoch.Add(50)
		server(e) // Local read can precede write completion on the sender.
		e.Kind, e.At = lquic.StreamHandlerDone, r.epoch.Add(70)
		server(e)
		e.Kind, e.At, e.EmptyFIN = lquic.StreamSent, r.epoch.Add(80), true
		server(e)
		e.Kind, e.At = lquic.StreamReceived, r.epoch.Add(90)
		client(e)
	}
	if err := r.check(); err != nil {
		t.Fatal(err)
	}
	for i := range r.samples {
		s := &r.samples[i]
		if s.id.Load() != uint64(8-i*4) || s.at[4].Load() != 60 || s.at[5].Load() != 50 ||
			s.client.lockNS.Load() != 4 || s.client.maxReady.Load() != 3 || s.client.pacing.Load() != 1 ||
			s.server.emptyFIN.Load() != 1 || s.client.emptyFIN.Load() != 0 {
			t.Fatalf("wrong attribution for request %d", i)
		}
	}
	r.elapsed = time.Millisecond
	var out bytes.Buffer
	r.report(&out)
	if !strings.Contains(out.String(), "T4-T5 p50_us=-0.010") {
		t.Fatal(out.String())
	}
	r.samples[1].at[5].Store(0)
	if err := r.check(); err == nil {
		t.Fatal("missing receive event passed validation")
	}
}

func TestVerifiedLoopbackTrace(t *testing.T) {
	for _, size := range []int{0, 1024, 8192} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			c := settings{n: 16, warm: 2, workers: 4, rate: 10000, size: size}
			r, err := run(t.Context(), c)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "trace.csv")
			if err := r.save(path); err != nil {
				t.Fatal(err)
			}
			if err := r.save(path); !errors.Is(err, os.ErrExist) {
				t.Fatal("replaced existing trace")
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
			if err != nil || len(rows) != c.n+1 || len(rows[0]) != 21 || rows[0][20] != "gc_overlap_ns" {
				t.Fatalf("rows=%d err=%v", len(rows), err)
			}
			seen := map[string]bool{}
			for i, row := range rows[1:] {
				if row[0] != strconv.Itoa(i) || seen[row[1]] || row[2] != strconv.Itoa(i*100000) || row[13] == "0" || row[17] == "0" {
					t.Fatalf("unexpected row %v", row)
				}
				seen[row[1]] = true
			}
		})
	}
}

func TestGCPauseOverlap(t *testing.T) {
	// Cross the ring boundary with two cycles, ignore an earlier warmup.
	stats := runtime.MemStats{NumGC: 257}
	stats.PauseEnd[254], stats.PauseNs[254] = 990, 8
	stats.PauseEnd[255], stats.PauseNs[255] = 1020, 10
	stats.PauseEnd[0], stats.PauseNs[0] = 1040, 5
	h := pauseHistory(1000, 1100, 100, 2, &stats)
	for _, tc := range []struct {
		start, end int64
		want       string
	}{
		{0, 10, "0"}, {0, 18, "8"}, {14, 38, "9"}, {0, 100, "15"}, {40, 100, "0"},
	} {
		if got := h.overlap(tc.start, tc.end); got != tc.want {
			t.Errorf("overlap(%d,%d) = %q, want %q", tc.start, tc.end, got, tc.want)
		}
	}
	if got := pauseHistory(1000, 1100, time.Second, 2, &stats).overlap(0, 100); got != "" {
		t.Fatalf("wall clock discontinuity reported as %q", got)
	}
	stats.PauseEnd[0] = 1010
	if got := pauseHistory(1000, 1100, 100, 2, &stats).overlap(0, 100); got != "" {
		t.Fatalf("reversed pause clock reported as %q", got)
	}
}

func TestGCOverwrittenHistory(t *testing.T) {
	stats := runtime.MemStats{NumGC: 257}
	for i := 1; i <= 256; i++ {
		stats.PauseEnd[i%256] = uint64(1000 + 10*i)
		stats.PauseNs[i%256] = 2
	}
	h := pauseHistory(1000, 4000, 3000, 257, &stats)
	if h.overlap(0, 5) != "" || h.overlap(1, 50) != "" || h.overlap(8, 20) != "4" || h.overlap(2900, 3000) != "0" {
		t.Fatal("failed to distinguish overwritten intervals from measured zeroes")
	}
}
