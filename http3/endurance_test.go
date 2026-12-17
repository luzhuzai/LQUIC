//go:build darwin || linux

package http3

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type enduranceUsage struct {
	Goroutines, FDs, Sockets             int
	HeapBytes, HeapObjects, PeakRSSBytes uint64
}

func readEnduranceUsage(t *testing.T) enduranceUsage {
	t.Helper()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	var r unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &r); err != nil {
		t.Fatal(err)
	}
	peak := uint64(r.Maxrss)
	if runtime.GOOS == "linux" {
		peak *= 1024
	}
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		t.Fatal(err)
	}
	sockets := 0
	for _, f := range entries {
		if fd, e := strconv.Atoi(f.Name()); e == nil {
			if _, e = unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE); e == nil {
				sockets++
			}
		}
	}
	return enduranceUsage{runtime.NumGoroutine(), len(entries), sockets, m.HeapAlloc, m.HeapObjects, peak}
}

// Exercise a real response cancellation after the server has started
// streaming, then verify reuse of the same connection on subsequent echoes.
func enduranceCancel(parent context.Context, tr *Transport, base string) error {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/cancel", nil)
	if err != nil {
		return err
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var first [1]byte
	if _, err = io.ReadFull(resp.Body, first[:]); err != nil {
		return err
	}
	if resp.StatusCode != 200 || first[0] != 'x' {
		return fmt.Errorf("unexpected cancellation response")
	}
	cancel()
	return nil
}

// TestHTTP3Endurance keeps a bounded working set even over multi-day runs.
// The test binary must remain awake for the whole phase. A gap invalidates it.
func TestHTTP3Endurance(t *testing.T) {
	raw := os.Getenv("LQUIC_H3_ENDURANCE")
	if raw == "" {
		t.Skip("set LQUIC_H3_ENDURANCE to a duration")
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < time.Second || d > 168*time.Hour {
		t.Fatalf("invalid endurance duration %q", raw)
	}
	mixed := os.Getenv("LQUIC_H3_MIXED") == "1"
	before := readEnduranceUsage(t)
	t.Logf("start=%s duration=%v mixed=%t before=%+v", time.Now().Format(time.RFC3339), d, mixed, before)
	payload := strings.Repeat("x", 256<<10)
	ep, srv, tr, closePair := soakEndpoints(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if mixed && r.URL.Path == "/cancel" {
			_, _ = io.WriteString(w, payload)
			return
		}
		soakEcho(w, r)
	}))
	closeOnce := sync.OnceFunc(closePair)
	defer closeOnce()
	base := "https://" + ep.Addr().String()
	peer, err := soakExchange(t.Context(), tr, base, "warm")
	if err != nil {
		t.Fatal(err)
	}
	small := strings.Repeat("LQUIC/h3", 64)
	large := strings.Repeat("LQUIC/h3", 4096)
	start := time.Now()
	report := min(time.Minute, d/5)
	nextReport := start.Add(report)
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()
	n, canceled := 0, 0
	for time.Since(start) < d {
		select {
		case <-ticker.C:
		case <-t.Context().Done():
			t.Fatal(t.Context().Err())
		}
		const workers = 4
		var wg sync.WaitGroup
		var failures [workers]error
		for i := range workers {
			id := n + i
			wg.Go(func() {
				part := small
				if mixed {
					switch id % 128 {
					case 0:
						failures[i] = enduranceCancel(t.Context(), tr, base)
						return
					case 1:
						part = ""
					case 2, 6, 10, 14, 18, 22, 26, 30:
						part = large
					}
				}
				p, err := soakPart(t.Context(), tr, base, strconv.Itoa(id), part)
				if err == nil && p != peer {
					err = fmt.Errorf("connection replaced")
				}
				failures[i] = err
			})
		}
		wg.Wait()
		for i, err := range failures {
			if err != nil {
				t.Fatalf("request %d: %v", n+i, err)
			}
		}
		if mixed && n%128 == 0 {
			canceled++
		}
		n += workers
		now := time.Now()
		if now.Before(nextReport) && now.Sub(start) < d {
			continue
		}
		gap := now.Round(0).Sub(start.Round(0)) - now.Sub(start)
		if gap.Abs() > time.Second {
			t.Fatalf("suspend or wall clock discontinuity %v", gap)
		}
		stats := srv.Stats()
		tr.mu.Lock()
		live, timers := len(tr.conns), 0
		for cc := range tr.conns {
			if cc.timer != nil {
				timers++
			}
		}
		tr.mu.Unlock()
		usage := readEnduranceUsage(t)
		t.Logf("elapsed=%v verified=%d cancellations=%d pool=%d idle_timers=%d transport_deadline=%t server=%+v usage=%+v", now.Sub(start), n-canceled, canceled, live, timers, !peer.conn.NextDeadline().IsZero(), stats, usage)
		if live != 1 || stats.Connections != 1 || stats.RejectedRequests != 0 {
			t.Fatal("connection or admission changed")
		}
		nextReport = now.Add(report)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	awaitH3State(t, ctx, func() bool { return srv.Stats().ActiveRequests == 0 })
	if got := srv.Stats().AdmittedRequests; got != uint64(n+1) {
		t.Fatalf("admitted %d, expected %d", got, n+1)
	}
	closeOnce()
	awaitH3State(t, ctx, func() bool { return srv.Stats().Connections == 0 && peer.conn.NextDeadline().IsZero() })
	tr.mu.Lock()
	live := len(tr.conns) + len(tr.pool)
	tr.mu.Unlock()
	if live != 0 {
		t.Fatal("client pool retained connections")
	}
	runtime.GC()
	after := readEnduranceUsage(t)
	t.Logf("closed=%s after=%+v", time.Now().Format(time.RFC3339), after)
	if after.Sockets > before.Sockets {
		t.Fatal("socket count increased after close")
	}
}
