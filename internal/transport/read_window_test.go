package transport

import (
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
)

func busyBodyStream(t *testing.T) *Stream {
	t.Helper()
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.recovery.RTT = recovery.RTTStats{Latest: 2 * time.Millisecond, Min: 500 * time.Microsecond, Initialized: true}
	c.recovery.Congestion.BytesInFlight = bulkFloor
	return st
}

func TestReadAheadBudget(t *testing.T) {
	st := busyBodyStream(t)
	c := st.conn
	if c.readAheadLocked(st.ID()) {
		t.Fatal("did not yield at the initial budget")
	}
	c.bulk = &bulkWindow{previous: bulkFloor + bulkTurn}
	if !c.readAheadLocked(st.ID()) {
		t.Fatal("delivery growth ignored")
	}
	c.recovery.Congestion.BytesInFlight += bulkTurn
	if c.readAheadLocked(st.ID()) {
		t.Fatal("did not yield at the measured budget")
	}
	c.recovery.RTT.Min = 3 * time.Millisecond
	if !c.readAheadLocked(st.ID()) {
		t.Fatal("long path limited")
	}
	c.recovery.RTT.Min = time.Millisecond
	for _, mode := range []string{"bbr", "cubic", "auto", "reno"} {
		c.cfg.CongestionControl = mode
		if !c.readAheadLocked(st.ID()) {
			t.Fatal(mode)
		}
	}
	c.cfg.CongestionControl = "newreno"
	c.streamPriorities = map[uint64]StreamPriority{st.ID(): {Urgency: 0}}
	if !c.readAheadLocked(st.ID()) {
		t.Fatal("priority stream held")
	}
}

func TestReadAheadBoundAndProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := busyBodyStream(t)
		start := time.Now()
		if err := WaitReadAhead(st); err != nil || time.Since(start) != 2*time.Millisecond {
			t.Fatal(err, time.Since(start))
		}
		done := make(chan error, 1)
		go func() { done <- WaitReadAhead(st) }()
		synctest.Wait()
		c := st.conn
		c.mu.Lock()
		c.recovery.Congestion.BytesInFlight--
		c.signalActivityLocked()
		c.mu.Unlock()
		if err := <-done; err != nil || time.Since(start) != 2*time.Millisecond {
			t.Fatal(err, time.Since(start))
		}
	})
}

func TestReadAheadReactsToDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := busyBodyStream(t)
		start := time.Now()
		done := make(chan error, 1)
		go func() { done <- WaitReadAhead(st) }()
		synctest.Wait()
		if err := st.SetWriteDeadline(time.Now().Add(100 * time.Microsecond)); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, os.ErrDeadlineExceeded) || time.Since(start) != 100*time.Microsecond {
			t.Fatal(err, time.Since(start))
		}
	})
}

func TestReadAheadStopAndNotifications(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st := busyBodyStream(t)
		done := make(chan error, 1)
		go func() { done <- WaitReadAhead(st) }()
		synctest.Wait()
		st.conn.mu.Lock()
		st.conn.signalActivityLocked()
		st.conn.mu.Unlock()
		synctest.Wait()
		select {
		case err := <-done:
			t.Fatalf("unrelated wake ended wait, %v", err)
		default:
		}
		if err := st.inner.StopSending(42); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, streams.ErrStopped) {
			t.Fatal(err)
		}
	})
}
