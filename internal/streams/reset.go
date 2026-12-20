package streams

import (
	"errors"
	"sort"
)

var ErrResetState = errors.New("QUIC stream reset code or reliable size changed illegally")

// ResetAt keeps only the reliable prefix, while charging the entire Final
// Size. Reordered resets cannot raise Reliable Size. See reset draft 11 §5.2.
func (s *Stream) ResetAt(finalSize, code, reliable uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canRead {
		return ErrStreamClosed
	}
	if reliable > finalSize || s.hasFinalSize && s.finalSize != finalSize || finalSize < s.readOffset {
		return ErrFinalSize
	}
	oldLimit := finalSize
	if s.resetCode != nil {
		oldLimit = s.reliableSize
		if *s.resetCode != code {
			return ErrResetState
		}
		reliable = min(reliable, s.reliableSize)
	}
	if err := s.manager.receiver.OnFinalSize(s.id, finalSize); err != nil {
		return err
	}
	s.finalSize, s.hasFinalSize = finalSize, true
	s.resetCode, s.reliableSize = &code, reliable
	if reliable <= s.readOffset {
		s.discardBufferedLocked()
	} else {
		if s.tail != nil && reliable < s.readOffset+s.receivedUnique {
			s.indexSequential()
		}
		if removed := s.buffer.truncate(reliable, oldLimit); removed > 0 {
			s.manager.releaseBuffer(removed)
			s.receivedUnique -= removed
		}
	}
	s.recordConsumedLocked()
	s.notifyReceiveLocked()
	if s.readCanceled || s.readOffset >= s.reliableSize {
		s.abortReadLocked()
	}
	return nil
}

func (s *Stream) recordConsumedLocked() (uint64, uint64) {
	count := s.readOffset
	if s.readCanceled {
		count = s.manager.receiver.StreamUsed(s.id)
	} else if s.resetCode != nil {
		// The discarded suffix no longer competes for receive capacity.
		count = s.finalSize - (s.reliableSize - min(s.reliableSize, s.readOffset))
	}
	return s.manager.receiver.Consume(s.id, count)
}

func (s *Stream) ReceiveFinalSize() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasFinalSize {
		return 0, false
	}
	return s.finalSize, true
}

func (m *Manager) Consumed() uint64              { return m.receiver.Consumed() }
func (m *Manager) ForgetReceiveStream(id uint64) { m.receiver.ForgetStream(id) }

func (s *Stream) WriteAborted() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.writeAborted == nil {
		s.writeAborted = make(chan struct{})
	}
	return s.writeAborted
}
func (s *Stream) abortWriteLocked() {
	if s.writeAborted == nil {
		s.writeAborted = make(chan struct{})
	}
	select {
	case <-s.writeAborted:
	default:
		close(s.writeAborted)
		s.notifyAbortLocked()
	}
}

type byteRange struct{ start, end uint64 }

// sendDelivery tracks acknowledged byte ranges, plus FIN or the reset
// declaring the latest (smallest) reliable size. Prefixes are compressed
// so ordered ACKs take constant space even on a long-lived stream.
type sendDelivery struct {
	prefix, minimum  uint64
	ranges           []byteRange
	resetCode        *uint64
	reliable         uint64
	finAck, resetAck bool
}

func (d *sendDelivery) complete(final uint64) bool {
	if d.resetCode != nil {
		return d.resetAck && d.prefix >= d.reliable
	}
	return d.finAck && d.prefix >= final
}

func (s *Stream) AckData(start, end uint64, fin bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := &s.delivery
	if end > s.sendOffset || start > end {
		return
	}
	if fin && end == s.sendOffset {
		d.finAck = true
	}
	if end <= d.prefix || start == end {
		return
	}
	if start <= d.prefix {
		d.prefix = end
		for len(d.ranges) > 0 && d.ranges[0].start <= d.prefix {
			d.prefix = max(d.prefix, d.ranges[0].end)
			d.ranges = d.ranges[1:]
		}
		return
	}
	i := sort.Search(len(d.ranges), func(i int) bool { return d.ranges[i].end >= start })
	j := i
	for j < len(d.ranges) && d.ranges[j].start <= end {
		start = min(start, d.ranges[j].start)
		end = max(end, d.ranges[j].end)
		j++
	}
	if i == j {
		d.ranges = append(d.ranges, byteRange{})
		copy(d.ranges[i+1:], d.ranges[i:])
	} else {
		d.ranges = append(d.ranges[:i+1], d.ranges[j:]...)
	}
	d.ranges[i] = byteRange{start, end}
}

func (s *Stream) AckReset(size uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.delivery.resetCode != nil && s.delivery.reliable == size {
		s.delivery.resetAck = true
	}
}

// SetReliableSize sets a monotonic application floor for a subsequent reset.
func (s *Stream) SetReliableSize(size uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canWrite || s.sendClosed {
		return ErrStreamClosed
	}
	if size < s.delivery.minimum || size > s.sendOffset {
		return ErrResetState
	}
	s.delivery.minimum = size
	return nil
}

// BeginReset rejects inconsistent repeats. A nil size uses the floor, as
// needed by a STOP_SENDING response or a normal application cancellation.
func (s *Stream) BeginReset(code uint64, size *uint64) (reliable, final uint64, changed bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := &s.delivery
	if !s.canWrite {
		return 0, 0, false, ErrStreamClosed
	}
	if s.sendClosed && d.complete(s.sendOffset) {
		return d.reliable, s.sendOffset, false, nil
	}
	n := d.minimum
	if size != nil {
		n = *size
	}
	if n < d.minimum || n > s.sendOffset {
		return 0, 0, false, ErrResetState
	}
	if d.resetCode != nil {
		if size == nil {
			return d.reliable, s.sendOffset, false, nil
		}
		if code != *d.resetCode || n > d.reliable {
			return 0, 0, false, ErrResetState
		}
		if n == d.reliable {
			return n, s.sendOffset, false, nil
		}
	}
	d.resetCode, d.reliable, d.resetAck = &code, n, false
	s.sendClosed = true
	s.abortWriteLocked()
	return n, s.sendOffset, true, nil
}

// NeedsData returns false for a duplicate copy that was acknowledged via
// another packet or path. A zero-length FIN is a separate obligation.
func (s *Stream) NeedsData(start, end uint64, fin bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := &s.delivery
	if d.resetCode != nil {
		if end > d.reliable || fin {
			return false
		}
	} else if fin && !d.finAck {
		return true
	}
	if start == end || end <= d.prefix {
		return false
	}
	i := sort.Search(len(d.ranges), func(i int) bool { return d.ranges[i].end >= end })
	return i == len(d.ranges) || d.ranges[i].start > start
}

func (s *Stream) NeedsReset(reliable uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	d := &s.delivery
	return d.resetCode != nil && !d.resetAck && d.reliable == reliable
}

func (s *Stream) SendClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.canWrite || s.sendClosed
}
