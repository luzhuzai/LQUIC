package transport

import "time"

// SetDeadline sets the read and write deadlines, including for operations
// already blocked. A zero time clears both. A deadline error matches
// os.ErrDeadlineExceeded and leaves the stream open for subsequent I/O.
func (s *Stream) SetDeadline(at time.Time) error {
	s.inner.SetDeadlines(&at, &at)
	return nil
}

// SetReadDeadline sets an absolute deadline for current and future reads.
// A zero time restores blocking reads. A timeout does not discard data.
func (s *Stream) SetReadDeadline(at time.Time) error {
	s.inner.SetDeadlines(&at, nil)
	return nil
}

// SetWriteDeadline sets an absolute deadline for current and future writes.
// A zero time restores blocking writes. On timeout, Write returns the number
// of bytes accepted so far. Retry only the remaining suffix.
func (s *Stream) SetWriteDeadline(at time.Time) error {
	s.inner.SetDeadlines(nil, &at)
	return nil
}

// An elapsed timer only wakes the I/O loop. The stream checks its current
// deadline under its own lock before consuming data or send credit, so a
// superseded timer cannot time out a later operation.
func deadlineTimer(at time.Time) <-chan time.Time {
	if at.IsZero() {
		return nil
	}
	return time.After(time.Until(at))
}
