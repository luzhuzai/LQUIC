package udpio

import (
	"net"
	"sync"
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

const datagramSize = 2048

const largeDatagramSize = 4096

var largeDatagrams = sync.Pool{New: func() any { return new([largeDatagramSize]byte) }}
var datagrams = sync.Pool{New: func() any { return new([datagramSize]byte) }}

func CopyDatagram(p []byte) []byte {
	if len(p) > datagramSize && len(p) <= largeDatagramSize {
		b := largeDatagrams.Get().(*[largeDatagramSize]byte)
		return b[:copy(b[:], p)]
	}
	if len(p) > datagramSize {
		return append([]byte(nil), p...)
	}
	b := datagrams.Get().(*[datagramSize]byte)
	return b[:copy(b[:], p)]
}

func ReleaseDatagram(b []byte) {
	if cap(b) == datagramSize {
		datagrams.Put((*[datagramSize]byte)(b[:datagramSize]))
	} else if cap(b) == largeDatagramSize {
		largeDatagrams.Put((*[largeDatagramSize]byte)(b[:largeDatagramSize]))
	}
}
