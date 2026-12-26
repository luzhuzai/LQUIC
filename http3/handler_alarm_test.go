package http3

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// Model a callback that the runtime has committed to dispatch but that
// has not yet acquired d.mu. Its timer cannot be stopped a second time.
func TestHandlerAlarmLateCallback(t *testing.T) {
	var d handlerDeadline
	defer d.stop()
	var calls atomic.Int32
	abort := func(*transport.Stream, uint64) error { calls.Add(1); return nil }
	d.set(time.Now().Add(time.Hour), nil, abort)
	d.mu.Lock()
	old := d.alarm
	if !old.timer.Stop() {
		d.mu.Unlock()
		t.Fatal("could not prepare the late callback")
	}
	d.detach()
	d.mu.Unlock()

	d.set(time.Now().Add(time.Hour), nil, abort)
	old.fire()
	d.mu.Lock()
	active := d.alarm != nil && d.alarm != old
	d.mu.Unlock()
	if !active || calls.Load() != 0 || d.err(nil) != nil {
		t.Fatal("detached callback affected the replacement alarm")
	}
	d.set(time.Time{}, nil, abort)
	d.stop()
	d.set(time.Now().Add(-time.Second), nil, abort)
	if calls.Load() != 0 || d.err(nil) != nil {
		t.Fatal("a closed deadline was rearmed")
	}
}

// If SetReadDeadline or SetWriteDeadline wins the lock before a late
// timeout callback, the already elapsed deadline must remain sticky.
func TestHandlerAlarmPastRefresh(t *testing.T) {
	var d handlerDeadline
	var calls atomic.Int32
	abort := func(*transport.Stream, uint64) error { calls.Add(1); return nil }
	d.set(time.Now().Add(time.Hour), nil, abort)
	d.mu.Lock()
	d.alarm.at = time.Now().Add(-time.Second)
	d.mu.Unlock()
	d.set(time.Time{}, nil, abort)
	d.set(time.Now().Add(time.Hour), nil, abort)
	d.stop()
	if calls.Load() != 1 || !errors.Is(d.err(nil), os.ErrDeadlineExceeded) {
		t.Fatal("a refresh lost an elapsed deadline")
	}
}

func TestHandlerAlarmConcurrentStop(t *testing.T) {
	var wg sync.WaitGroup
	for range 64 {
		wg.Go(func() {
			var d handlerDeadline
			stream := &transport.Stream{}
			var calls atomic.Int32
			cancel := func(st *transport.Stream, code uint64) error {
				if st != stream || code != errRequestCanceled {
					t.Error("expired a different stream")
				}
				calls.Add(1)
				return nil
			}
			for range 8 {
				d.set(time.Now().Add(5*time.Microsecond), stream, cancel)
				d.set(time.Time{}, stream, cancel)
			}
			d.stop()
			if n := calls.Load(); n > 1 || (n == 1) != errors.Is(d.err(nil), os.ErrDeadlineExceeded) {
				t.Errorf("abort count %d, deadline error %v", n, d.err(nil))
			}
		})
	}
	wg.Wait()
}
