package http3

import (
	"errors"
	"io"
	"sync"
	"time"
)

// The decoder serializes all three instruction types. Copy them into
// one ordered, bounded queue so waiting on QUIC credit never holds the
// decoder's feedback lock. Only section acknowledgments can be
// coalesced. An independent deadline flushes even a solitary acknowledgment.
// Cancellations and insert count increments always expedite the whole FIFO.
type feedbackQueue struct {
	try     func([]byte) (int, error)
	delay   time.Duration
	flushAt time.Time
	busy    bool
	mu      sync.Mutex
	pending []byte
	first   time.Time
	wake    chan struct{}
	err     error
}

const maxFeedbackBytes = 4096

func (q *feedbackQueue) Write(p []byte) (int, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil {
		return 0, q.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) > maxFeedbackBytes-len(q.pending) {
		q.err = errors.New("http3: QPACK feedback queue exhausted")
		return 0, q.err
	}
	total := len(p)
	// Never bypass an earlier batch that has been swapped out for writing.
	ack := q.delay > 0 && p[0]&0x80 != 0
	if !ack && q.try != nil && !q.busy && len(q.pending) == 0 {
		n, err := q.try(p)
		if err != nil {
			q.err = err
			return n, err
		}
		if n == total {
			return total, nil
		}
		p = p[n:]
	}
	wake := len(q.pending) == 0
	if wake {
		q.first = time.Now()
		if ack {
			q.flushAt = q.first.Add(q.delay)
		}
	}
	q.pending = append(q.pending, p...)
	if !q.flushAt.IsZero() && (!ack || len(q.pending) >= 64) {
		q.flushAt = time.Time{}
		wake = true
	}
	if wake {
		select {
		case q.wake <- struct{}{}:
		default:
		}
	}
	return total, nil
}

func (q *feedbackQueue) run(done <-chan struct{}, writer criticalWriter) error {
	var batch []byte
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	var alarm <-chan time.Time
	for {
		select {
		case <-done:
			return nil
		case <-q.wake:
		case <-alarm:
		}
		alarm = nil
		q.mu.Lock()
		if q.err != nil {
			err := q.err
			q.mu.Unlock()
			return err
		}
		if len(q.pending) == 0 {
			q.mu.Unlock()
			continue
		}
		if !q.flushAt.IsZero() {
			if d := time.Until(q.flushAt); d > 0 {
				q.mu.Unlock()
				if timer == nil {
					timer = time.NewTimer(d)
				} else {
					timer.Reset(d)
				}
				alarm = timer.C
				continue
			}
		}
		q.flushAt = time.Time{}
		q.busy = true
		batch, q.pending = q.pending, batch[:0]
		timeout := writer.timeout - time.Since(q.first)
		q.mu.Unlock()
		w := writer
		w.timeout = timeout
		if timeout <= 0 {
			err := errors.New("http3: QPACK feedback timeout")
			q.mu.Lock()
			q.err = err
			q.busy = false
			q.mu.Unlock()
			w.expire()
			return err
		}
		n, err := w.Write(batch)
		if err == nil && n != len(batch) {
			err = io.ErrShortWrite
		}
		q.mu.Lock()
		q.busy = false
		if err != nil {
			q.err = err
		}
		err = q.err
		q.mu.Unlock()
		if err != nil {
			return err
		}
	}
}
