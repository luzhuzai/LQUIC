package http3

import (
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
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

// The per-request deadline stays with the body or response writer. Only
// the timer is reusable. A method expression avoids binding a stream in a
// fresh closure each time a handler changes its deadline.
type cancelDirection func(*transport.Stream, uint64) error

type handlerAlarm struct {
	at     time.Time
	timer  *time.Timer
	owner  *handlerDeadline
	stream *transport.Stream
	abort  cancelDirection
}

var handlerAlarms = sync.Pool{New: func() any { return new(handlerAlarm) }}

func (a *handlerAlarm) release() {
	*a = handlerAlarm{timer: a.timer}
	handlerAlarms.Put(a)
}

func (a *handlerAlarm) fire() {
	d := a.owner
	d.mu.Lock()
	// A refresh or a close can win the lock after AfterFunc committed
	// to this callback. A detached callback only returns its own alarm.
	if d.alarm == a {
		if wait := time.Until(a.at); wait > 0 {
			// Caller-supplied wall-clock deadlines can move into the future.
			a.timer.Reset(wait)
			d.mu.Unlock()
			return
		}
		d.alarm = nil
		d.expire(a.stream, a.abort)
	}
	d.mu.Unlock()
	a.release()
}

// The caller holds d.mu. If Stop fails the callback owns the alarm until
// it has observed detachment. Never wait for it while holding the lock.
func (d *handlerDeadline) detach() {
	a := d.alarm
	d.alarm = nil
	if a.timer.Stop() {
		a.release()
	}
}

func (d *handlerDeadline) set(at time.Time, stream *transport.Stream, abort cancelDirection) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed || d.expired.Load() {
		return
	}
	if a := d.alarm; a != nil {
		prior := a.at
		d.detach()
		// A timer might not have run yet at the instant of a refresh.
		if !time.Now().Before(prior) {
			d.expire(stream, abort)
			return
		}
	}
	if at.IsZero() {
		return
	}
	wait := time.Until(at)
	if wait <= 0 {
		d.expire(stream, abort)
		return
	}
	a := handlerAlarms.Get().(*handlerAlarm)
	a.at, a.owner, a.stream, a.abort = at, d, stream, abort
	d.alarm = a
	if a.timer == nil {
		a.timer = time.AfterFunc(wait, a.fire)
	} else {
		a.timer.Reset(wait)
	}
}

func (d *handlerDeadline) expire(stream *transport.Stream, abort cancelDirection) {
	if !d.expired.Swap(true) {
		_ = abort(stream, errRequestCanceled)
	}
}

func (d *handlerDeadline) stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.closed = true
	if d.alarm != nil {
		d.detach()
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
		w.readDeadline.set(at, w.stream, (*transport.Stream).CancelRead)
	}
	return nil
}

func (w *responseWriter) SetWriteDeadline(at time.Time) error {
	w.writeDeadline.set(at, w.stream, (*transport.Stream).CancelWrite)
	return nil
}

// Request streams in HTTP/3 always allow concurrent reads and writes.
func (w *responseWriter) EnableFullDuplex() error { return nil }
