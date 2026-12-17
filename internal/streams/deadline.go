package streams

import (
	"os"
	"time"
)

// Deadlines are shared by every handle to a stream and protected by Stream.mu.
// Streams that never set a deadline or block a write need no extra allocation.
type streamDeadlines struct {
	read, write  time.Time
	writeChanged chan struct{}
}

func deadlineError(at time.Time) error {
	if !at.IsZero() && !time.Now().Before(at) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

// SetDeadlines updates the selected directions. A nil argument leaves a
// deadline alone, while a zero time clears it. No timer is retained on an
// idle or retired stream.
func (s *Stream) SetDeadlines(read, write *time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deadlines == nil {
		if (read == nil || read.IsZero()) && (write == nil || write.IsZero()) {
			return
		}
		s.deadlines = new(streamDeadlines)
	}
	d := s.deadlines
	if read != nil && d.read != *read {
		d.read = *read
		// A read can be blocked before its first deadline is installed.
		// Wake every reader on the old channel and preserve notification
		// of any data that arrived between Read and ReadWait.
		close(s.readable)
		s.readable = make(chan struct{}, 1)
		s.signalReadable()
	}
	if write != nil && d.write != *write {
		d.write = *write
		if d.writeChanged != nil {
			close(d.writeChanged)
			d.writeChanged = nil
		}
	}
}

// ReadWait snapshots the notification channel and its deadline atomically.
func (s *Stream) ReadWait() (<-chan struct{}, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deadlines == nil {
		return s.readable, time.Time{}
	}
	return s.readable, s.deadlines.read
}

// WriteWait only wakes writers on this stream when their deadline changes.
// A full transport send queue can block a writer before WriteWithFIN has
// had a chance to check the deadline.
func (s *Stream) WriteWait() (changed <-chan struct{}, at time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deadlines == nil {
		s.deadlines = new(streamDeadlines)
	}
	d := s.deadlines
	if err := deadlineError(d.write); err != nil {
		return nil, time.Time{}, err
	}
	if d.writeChanged == nil {
		d.writeChanged = make(chan struct{})
	}
	return d.writeChanged, d.write, nil
}
