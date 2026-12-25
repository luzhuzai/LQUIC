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
		// Wake all current readers. The next wait checks for buffered
		// data when it installs the new notification channel.
		if s.readable != nil {
			close(s.readable)
			s.readable = nil
		}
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
	return s.WaitInto(nil)
}

// MinReadOffer admits a destination large enough for an ordinary path
// packet, including the end of a DATA frame clipped by the reader.
const MinReadOffer = packetSize

// WaitInto lets one blocked reader offer its destination as the next
// sequential page. A nonempty borrowed page is always the head. Normal
// credit, deadline and overlap rules apply until the reader consumes it.
// On error, the caller must withdraw the buffer before returning to its owner.
func (s *Stream) WaitInto(dst []byte) (<-chan struct{}, time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.waitIntoLocked(dst, false)
}

func (s *Stream) waitIntoLocked(dst []byte, wouldBlock bool) (<-chan struct{}, time.Time) {
	// An empty sparse index can survive the read that closed the last
	// gap. It has no unread bytes and cannot conflict with this offer.
	offer := len(dst) >= MinReadOffer && s.tail == nil && len(s.buffer) == 0 && !s.readEnded.Load()
	// A prior partial read can leave a wake buffered. It is safe to
	// discard only when we know there is no readable byte under this lock.
	if (wouldBlock || offer) && s.readable != nil {
		select {
		case <-s.readable:
		default:
		}
	}
	if offer {
		p := receivePages.Get().(*receivePage)
		limit := min(len(dst), int(^uint16(0)))
		p.data, p.next, p.borrowed = dst[:limit:limit], p, true
		s.tail = p
	}
	if s.deadlines == nil {
		return s.readableLocked(), time.Time{}
	}
	return s.readableLocked(), s.deadlines.read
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
