package http3

import (
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// HTTP deadlines belong to one stream direction, never the shared UDP
// socket. Once a timeout has reset a direction, clearing its timer cannot
// restore it. This matches http.ResponseController's sticky deadlines.
type handlerDeadline struct {
	mu      sync.Mutex
	alarm   *handlerAlarm
	closed  bool
	expired atomic.Bool
}

// Only handlers that install a nonzero timeout need timer state.
type handlerAlarm struct {
	at    time.Time
	timer *time.Timer
}

func (d *handlerDeadline) set(at time.Time, abort func(uint64) error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.expired.Load() {
		return
	}
	if d.alarm != nil {
		d.alarm.timer.Stop()
	}
	// A timer might not have run yet at the instant of a refresh.
	if d.alarm != nil && !time.Now().Before(d.alarm.at) {
		d.expire(abort)
		return
	}
	if at.IsZero() {
		d.alarm = nil
		return
	}
	wait := time.Until(at)
	if wait <= 0 {
		d.expire(abort)
		return
	}
	if d.alarm == nil {
		d.alarm = &handlerAlarm{}
	}
	d.alarm.at = at
	d.alarm.timer = time.AfterFunc(wait, func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		// Stop cannot retract a callback already waiting for the lock.
		if !d.closed && d.alarm != nil && !time.Now().Before(d.alarm.at) {
			d.expire(abort)
		}
	})
}

func (d *handlerDeadline) expire(abort func(uint64) error) {
	if !d.expired.Swap(true) {
		_ = abort(errRequestCanceled)
	}
}

func (d *handlerDeadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.alarm != nil {
		d.alarm.timer.Stop()
		d.alarm = nil
	}
}

func (d *handlerDeadline) err(err error) error {
	if d != nil && d.expired.Load() {
		return os.ErrDeadlineExceeded
	}
	return err
}

func (w *responseWriter) SetReadDeadline(at time.Time) error {
	if !w.push {
		w.readDeadline.set(at, w.stream.CancelRead)
	}
	return nil
}

func (w *responseWriter) SetWriteDeadline(at time.Time) error {
	w.writeDeadline.set(at, w.stream.CancelWrite)
	return nil
}

// Request streams in HTTP/3 always allow concurrent reads and writes.
func (w *responseWriter) EnableFullDuplex() error { return nil }
