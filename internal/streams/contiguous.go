package streams

import "sync"

const receivePageSize = 1512 // 1536-byte allocation including allocator metadata

// Sequential arrivals need neither an offset index nor a presence bitmap.
// A circular list uses a single tail pointer per stream. The head is
// tail.next. Both ends are protected by the stream lock.
type receivePage struct {
	next   *receivePage
	lo, hi uint16
	data   [receivePageSize]byte
}

var receivePages = sync.Pool{New: func() any { return new(receivePage) }}

func (s *Stream) appendSequential(data []byte) {
	for len(data) > 0 {
		p := s.tail
		if p == nil || int(p.hi) == len(p.data) {
			p = receivePages.Get().(*receivePage)
			if s.tail == nil {
				p.next = p
			} else {
				p.next, s.tail.next = s.tail.next, p
			}
			s.tail = p
		}
		n := copy(p.data[p.hi:], data)
		p.hi += uint16(n)
		data = data[n:]
	}
}

func (s *Stream) dropHead() {
	head := s.tail.next
	if head == s.tail {
		s.tail = nil
	} else {
		s.tail.next = head.next
	}
	head.next, head.lo, head.hi = nil, 0, 0
	receivePages.Put(head)
}

func (s *Stream) readSequential(dst []byte) int {
	total := 0
	for s.tail != nil && total < len(dst) {
		p := s.tail.next
		n := copy(dst[total:], p.data[p.lo:p.hi])
		total += n
		p.lo += uint16(n)
		if p.lo == p.hi {
			s.dropHead()
		}
	}
	return total
}

// On the first gap, overlap, or truncation, move the unread prefix into
// the normal sparse index. Release pages as we go. This does not change
// the stream's offsets or the connection's reserved receive credit.
func (s *Stream) indexSequential() {
	s.buffer = smallReassemblies.Get().(reassembly)
	off := s.readOffset
	for s.tail != nil {
		p := s.tail.next
		s.buffer.put(off, p.data[p.lo:p.hi])
		off += uint64(p.hi - p.lo)
		s.dropHead()
	}
}
