package streams

import (
	"bytes"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Sequential arrivals need neither an offset index nor a presence bitmap.
// A circular list uses a single tail pointer per stream. The head is
// tail.next. Both ends are protected by the stream lock.
type receivePage struct {
	next     *receivePage
	lo, hi   uint16
	inline   bool
	borrowed bool
	packet   bool
	repeat   uint8 // extra complete copies after the first unread suffix
	data     []byte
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
	// Keep complete, repeated runs in one page while a reader lags. A
	// borrowed destination is never compared or retained in this form.
	realign := false
	if p := s.tail; len(data) >= packetbuf.Size*7/8 && len(data) <= packetbuf.Size && p != nil &&
		!p.borrowed && p.hi >= packetbuf.Size*7/8 && p.repeat < 15 &&
		bytes.Equal(p.data[p.hi-32:p.hi], data[len(data)-32:]) {
		if int(p.hi) == len(data) {
			if bytes.Equal(p.data[:len(data)-32], data[:len(data)-32]) {
				p.repeat++
				return
			}
		} else if int(p.hi) < len(data) {
			// A header or an earlier write can shift the first complete run
			// across pages. Start the next full page on the frame boundary if
			// its predecessor already holds a matching suffix.
			realign = bytes.Equal(p.data[:p.hi-32], data[len(data)-int(p.hi):len(data)-32])
		}
	}
	for len(data) > 0 {
		p := s.tail
		if !realign && p != nil && p.repeat == 0 && int(p.hi) < len(p.data) {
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
		s.linkPage(p)
		data = data[p.hi:]
	}
}

func (s *Stream) linkPage(p *receivePage) {
	if s.tail == nil {
		p.next = p
	} else {
		p.next, s.tail.next = s.tail.next, p
	}
	s.tail = p
}

// Keep nearly full, single-frame packets as pages. A pending read is a
// cheaper destination, and small fragments pack better in inline pages.
const packetSize = packetbuf.PathSize

func (s *Stream) takePacket(data []byte, scratch *[]byte, start int) bool {
	if len(data) < packetSize*7/8 || cap(*scratch) != packetSize || start < 0 ||
		start > packetSize-len(data) {
		return false
	}
	// Alternating large and tiny frames can otherwise strand an almost
	// empty inline page for each packet. Fill those pages before swapping.
	if tail := s.tail; tail != nil && !tail.packet {
		left := len(tail.data) - int(tail.hi)
		if left > packetSize/8 || (tail.borrowed && left > 0) {
			return false
		}
	}
	buf := (*scratch)[:packetSize]
	if &data[0] != &buf[start] {
		return false
	}
	p := receivePages.Get().(*receivePage)
	p.data, p.lo, p.hi, p.packet = buf, uint16(start), uint16(start+len(data)), true
	*scratch = packetbuf.GetPath()[:0]
	s.linkPage(p)
	return true
}

func (s *Stream) dropHead() {
	head := s.tail.next
	if head == s.tail {
		s.tail = nil
	} else {
		s.tail.next = head.next
	}
	head.next, head.lo, head.hi, head.repeat = nil, 0, 0, 0
	if head.inline {
		smallReceivePages.Put(head)
		return
	}
	if head.packet {
		packetbuf.PutPath((*[packetSize]byte)(head.data))
		head.packet = false
	} else if !head.borrowed {
		wire.ReleaseStreamBlock(head.data)
	}
	head.borrowed = false
	head.data = nil
	receivePages.Put(head)
}

func (s *Stream) readSequential(dst []byte) int {
	total := 0
	for s.tail != nil && total < len(dst) {
		p := s.tail.next
		n := int(p.hi - p.lo)
		if !p.borrowed || p.lo != 0 || n > len(dst)-total || &p.data[0] != &dst[total] {
			n = copy(dst[total:], p.data[p.lo:p.hi])
		}
		total += n
		p.lo += uint16(n)
		if p.lo == p.hi {
			if p.repeat != 0 {
				p.repeat--
				p.lo = 0
				continue
			}
			s.dropHead()
		}
	}
	return total
}

// On the first gap, overlap, or truncation, move the unread prefix into
// the normal sparse index. Release pages as we go. This does not change
// the stream's offsets or the connection's reserved receive credit.
func (s *Stream) indexSequential() {
	if s.buffer == nil {
		s.buffer = smallReassemblies.Get().(reassembly)
	}
	off := s.readOffset
	for s.tail != nil {
		p := s.tail.next
		s.buffer.put(off, p.data[p.lo:p.hi])
		off += uint64(p.hi - p.lo)
		for range p.repeat {
			s.buffer.put(off, p.data[:p.hi])
			off += uint64(p.hi)
		}
		s.dropHead()
	}
}

// WithdrawRead preserves any received bytes on a deadline or connection
// error. The ordinary success path consumes the whole borrowed page in
// readSequential because its capacity never exceeds the original read.
func (s *Stream) WithdrawRead(dst []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tail == nil || len(dst) == 0 {
		return
	}
	p := s.tail.next
	if !p.borrowed || &p.data[0] != &dst[0] {
		return
	}
	unread := p.data[p.lo:p.hi]
	s.dropHead()
	if len(unread) == 0 {
		return
	}
	// The queue beyond this page is already owned. Copy just the
	// borrowed prefix, then splice any following pages back in.
	tail := s.tail
	s.tail = nil
	s.appendSequential(unread)
	if tail != nil {
		tail.next, s.tail.next = s.tail.next, tail.next
		s.tail = tail
	}
}
