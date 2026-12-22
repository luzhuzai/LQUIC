package udpio

import (
	"net"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
)

// ReadDatagram returns one independently owned packet. The caller must
// ReleaseDatagram it after use. Only ordinary and GRO reads need a
// persistent full-size scratch buffer. A vector read already has storage.
func (s *Socket) ReadDatagram() ([]byte, *net.UDPAddr, uint8, error) {
	if b, a, mark, ok, err := s.readVectorDatagram(); ok {
		return b, a, mark, err
	}
	if s.scratch == nil {
		s.scratch = make([]byte, 65535)
	}
	n, a, mark, err := s.ReadFromUDP(s.scratch)
	if err != nil {
		return nil, a, mark, err
	}
	return CopyDatagram(s.scratch[:n]), a, mark, nil
}

// ACKs and other short control packets need much less queue memory than
// full-sized stream packets. Keep separate pools for common MTUs so a burst
// of control traffic cannot strand all of the larger buffers.
const (
	shortDatagramSize = 256
	pathDatagramSize  = 1536
	datagramSize      = 2048
	largeDatagramSize = packetbuf.Size
)

var shortDatagrams = sync.Pool{New: func() any { return new([shortDatagramSize]byte) }}
var pathDatagrams = sync.Pool{New: func() any { return new([pathDatagramSize]byte) }}
var datagrams = sync.Pool{New: func() any { return new([datagramSize]byte) }}

func CopyDatagram(p []byte) []byte {
	switch {
	case len(p) <= shortDatagramSize:
		b := shortDatagrams.Get().(*[shortDatagramSize]byte)
		return b[:copy(b[:], p)]
	case len(p) <= pathDatagramSize:
		b := pathDatagrams.Get().(*[pathDatagramSize]byte)
		return b[:copy(b[:], p)]
	default:
		return copyOversizedDatagram(p, nil)
	}
}

// copyOversizedDatagram joins an MTU-sized head and its optional spill
// directly in the destination. No intermediate buffer is needed.
func copyOversizedDatagram(head, spill []byte) []byte {
	n := len(head) + len(spill)
	switch {
	case n <= datagramSize:
		b := datagrams.Get().(*[datagramSize]byte)
		return append(b[:copy(b[:], head)], spill...)
	case n <= largeDatagramSize:
		if len(spill) == 0 {
			return packetbuf.Copy(head)
		}
		return packetbuf.CopyParts(head, spill)
	default:
		b := make([]byte, n)
		copy(b, head)
		copy(b[len(head):], spill)
		return b
	}
}

func ReleaseDatagram(b []byte) {
	switch cap(b) {
	case shortDatagramSize:
		shortDatagrams.Put((*[shortDatagramSize]byte)(b[:shortDatagramSize]))
	case pathDatagramSize:
		pathDatagrams.Put((*[pathDatagramSize]byte)(b[:pathDatagramSize]))
	case datagramSize:
		datagrams.Put((*[datagramSize]byte)(b[:datagramSize]))
	case largeDatagramSize:
		packetbuf.Put((*[largeDatagramSize]byte)(b[:largeDatagramSize]))
	}
}
