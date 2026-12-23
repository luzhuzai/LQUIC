package transport

import (
	"io"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// ReadVarInt reads exactly one QUIC variable-length integer. A concrete
// stream read keeps the eight-byte scratch on the stack, even on a short
// delivery. A frame header must never consume the first payload byte.
func ReadVarInt(s *Stream) (uint64, error) {
	var buf [8]byte
	first, err := s.read(buf[:], nil, true)
	if err != nil {
		return 0, err
	}
	if buf[0] < 64 {
		return uint64(buf[0]), nil
	}
	width := 1 << (buf[0] >> 6)
	for i := first; i < width; {
		n, err := s.Read(buf[i:width])
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
		i += n
	}
	value, _, err := wire.ParseVarInt(buf[:width])
	return value, err
}
