package streams

import (
	"sync"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Sequential arrivals need neither an offset index nor a presence bitmap.
// A circular list uses a single tail pointer per stream. The head is
// tail.next. Both ends are protected by the stream lock.
type receivePage struct {
	next   *receivePage
	lo, hi uint16
	inline bool
	data   []byte
}

// Keep a single allocation for ordinary path sizes. Jumbo pages reuse
// the recovery pool, so bidirectional bursts share the same spare capacity.
const inlinePayload = 1488

type smallReceivePage struct {
	receivePage
	storage [inlinePayload]byte
}

var smallReceivePages = sync.Pool{New: func() any {
	page := new(smallReceivePage)
	page.inline = true
	page.data = page.storage[:]
	return &page.receivePage
}}

var receivePages = sync.Pool{New: func() any { return new(receivePage) }}

func (s *Stream) appendSequential(data []byte) {
	for len(data) > 0 {
		p := s.tail
		if p != nil && int(p.hi) < len(p.data) {
			n := copy(p.data[p.hi:], data)
			p.hi += uint16(n)
			data = data[n:]
			continue
		}
		if len(data) <= inlinePayload {
			p = smallReceivePages.Get().(*receivePage)
			p.hi = uint16(copy(p.data, data))
		} else {
			p = receivePages.Get().(*receivePage)
			b := wire.CopyStreamBlock(data)
			p.data, p.hi = b[:cap(b)], uint16(len(b))
		}
		if s.tail == nil {
			p.next = p
		} else {
			p.next, s.tail.next = s.tail.next, p
		}
		s.tail = p
		data = data[p.hi:]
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
	if head.inline {
		smallReceivePages.Put(head)
		return
	}
	wire.ReleaseStreamBlock(head.data)
	head.data = nil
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
