package wire

import (
	"errors"
	"fmt"
)

const MaxVarInt uint64 = (1 << 62) - 1

var (
	ErrTruncated  = errors.New("quic wire: truncated input")
	ErrMalformed  = errors.New("quic wire: malformed input")
	ErrValueRange = errors.New("quic wire: value out of range")
)

// VarIntLen returns the encoded width of v, or zero if v is not a QUIC varint.
func VarIntLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	case v <= MaxVarInt:
		return 8
	default:
		return 0
	}
}

// AppendVarInt appends v in the shortest legal QUIC variable-length encoding.
func AppendVarInt(dst []byte, v uint64) ([]byte, error) {
	n := VarIntLen(v)
	if n == 0 {
		return dst, ErrValueRange
	}
	start := len(dst)
	dst = append(dst, make([]byte, n)...)
	switch n {
	case 1:
		dst[start] = byte(v)
	case 2:
		dst[start] = byte(v>>8) | 0x40
		dst[start+1] = byte(v)
	case 4:
		dst[start] = byte(v>>24) | 0x80
		for i := 1; i < 4; i++ {
			dst[start+i] = byte(v >> (8 * (3 - i)))
		}
	case 8:
		dst[start] = byte(v>>56) | 0xc0
		for i := 1; i < 8; i++ {
			dst[start+i] = byte(v >> (8 * (7 - i)))
		}
	}
	return dst, nil
}

// ParseVarInt decodes a QUIC variable-length integer and returns its width.
func ParseVarInt(src []byte) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, ErrTruncated
	}
	n := 1 << (src[0] >> 6)
	if len(src) < n {
		return 0, 0, ErrTruncated
	}
	v := uint64(src[0] & 0x3f)
	for _, b := range src[1:n] {
		v = (v << 8) | uint64(b)
	}
	return v, n, nil
}

func appendVar(dst []byte, v uint64) ([]byte, error) { return AppendVarInt(dst, v) }
func parseVar(src []byte, off *int) (uint64, error) {
	if *off < 0 || *off > len(src) {
		return 0, ErrMalformed
	}
	v, n, err := ParseVarInt(src[*off:])
	if err != nil {
		return 0, err
	}
	*off += n
	return v, nil
}

func checkedInt(v uint64) (int, error) {
	if v > uint64(^uint(0)>>1) {
		return 0, fmt.Errorf("%w: length does not fit int", ErrValueRange)
	}
	return int(v), nil
}
