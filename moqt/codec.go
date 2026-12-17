// Package moqt implements the MOQT application protocol wire format and a
// small in-memory publisher/subscriber/relay model. It is independent of any
// third-party QUIC implementation. Draft behavior is pinned in doc.go.
package moqt

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
)

var (
	ErrMalformed = errors.New("moqt: malformed wire data")
	ErrTruncated = errors.New("moqt: truncated wire data")
	ErrProtocol  = errors.New("moqt: protocol violation")
)

const MaxVarInt uint64 = ^uint64(0)

var maxInt = int(^uint(0) >> 1)

func appendVarint(dst []byte, v uint64) ([]byte, error) {
	// MOQT vi64 is not the QUIC transport varint: leading one bits select a
	// width from one through nine bytes and all uint64 values are representable.
	n := 1
	for bits := 7; bits <= 56 && v >= uint64(1)<<bits; bits += 7 {
		n++
	}
	if n > 9 {
		return dst, fmt.Errorf("%w: varint out of range", ErrMalformed)
	}
	var b [9]byte
	for i := n - 1; i > 0; i-- {
		b[i] = byte(v)
		v >>= 8
	}
	prefix := byte(0xff)
	if n < 9 {
		prefix = byte((1<<(n-1))-1) << (9 - n)
	}
	b[0] = byte(v) | prefix
	return append(dst, b[:n]...), nil
}

func vi64Width(first byte) int { return 1 + bits.LeadingZeros8(^first) }

func readVarint(src []byte, off *int) (uint64, error) {
	if *off < 0 || *off >= len(src) {
		return 0, ErrTruncated
	}
	n := vi64Width(src[*off])
	if len(src)-*off < n {
		return 0, ErrTruncated
	}
	var v uint64
	if n == 9 {
		v = 0
	} else {
		v = uint64(src[*off] & byte((1<<(8-n))-1))
	}
	for _, b := range src[*off+1 : *off+n] {
		v = (v << 8) | uint64(b)
	}
	*off += n
	return v, nil
}

func appendLengthPrefixed(dst, value []byte) ([]byte, error) {
	var err error
	dst, err = appendVarint(dst, uint64(len(value)))
	if err != nil {
		return dst, err
	}
	return append(dst, value...), nil
}

func readLengthPrefixed(src []byte, off *int) ([]byte, error) {
	n, err := readVarint(src, off)
	if err != nil {
		return nil, err
	}
	if n > uint64(len(src)-*off) || n > uint64(maxInt) {
		return nil, ErrTruncated
	}
	end := *off + int(n)
	b := append([]byte(nil), src[*off:end]...)
	*off = end
	return b, nil
}

func appendUint8(dst []byte, n uint8) []byte { return append(dst, n) }

func appendUint16(dst []byte, n uint16) []byte {
	var b [2]byte
	binary.BigEndian.PutUint16(b[:], n)
	return append(dst, b[:]...)
}

func appendUint32(dst []byte, n uint32) []byte {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], n)
	return append(dst, b[:]...)
}

func appendUint64(dst []byte, n uint64) []byte {
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], n)
	return append(dst, b[:]...)
}

func readFixed(src []byte, off *int, n int) ([]byte, error) {
	if n < 0 || *off < 0 || n > len(src)-*off {
		return nil, ErrTruncated
	}
	b := src[*off : *off+n]
	*off += n
	return b, nil
}

// Location identifies an object in a track.
type Location struct{ Group, Object uint64 }

func (l Location) appendTo(dst []byte) ([]byte, error) {
	var err error
	if dst, err = appendVarint(dst, l.Group); err != nil {
		return dst, err
	}
	return appendVarint(dst, l.Object)
}

func readLocation(src []byte, off *int) (Location, error) {
	g, err := readVarint(src, off)
	if err != nil {
		return Location{}, err
	}
	o, err := readVarint(src, off)
	return Location{Group: g, Object: o}, err
}

// Namespace is encoded as a tuple of length-prefixed byte strings. Bytes are
// preserved exactly; callers can apply the draft's UTF-8/name rules as needed.
type Namespace [][]byte

func (n Namespace) appendTo(dst []byte) ([]byte, error) {
	var err error
	if len(n) > 32 {
		return nil, fmt.Errorf("%w: namespace must contain at most 32 fields", ErrProtocol)
	}
	total := 0
	for _, component := range n {
		if len(component) == 0 {
			return nil, fmt.Errorf("%w: empty namespace field", ErrProtocol)
		}
		if len(component) > 4096-total {
			return nil, fmt.Errorf("%w: namespace exceeds 4096 bytes", ErrProtocol)
		}
		total += len(component)
	}
	dst, err = appendVarint(dst, uint64(len(n)))
	if err != nil {
		return dst, err
	}
	for _, component := range n {
		dst, err = appendLengthPrefixed(dst, component)
		if err != nil {
			return dst, err
		}
	}
	return dst, nil
}

func readNamespace(src []byte, off *int) (Namespace, error) {
	count, err := readVarint(src, off)
	if err != nil {
		return nil, err
	}
	if count > 32 {
		return nil, fmt.Errorf("%w: invalid namespace field count", ErrProtocol)
	}
	n := make(Namespace, 0, int(count))
	total := 0
	for i := uint64(0); i < count; i++ {
		part, err := readLengthPrefixed(src, off)
		if err != nil {
			return nil, err
		}
		if len(part) == 0 {
			return nil, fmt.Errorf("%w: empty namespace field", ErrProtocol)
		}
		if len(part) > 4096-total {
			return nil, fmt.Errorf("%w: namespace exceeds 4096 bytes", ErrProtocol)
		}
		total += len(part)
		n = append(n, part)
	}
	return n, nil
}

func (n Namespace) Equal(other Namespace) bool {
	if len(n) != len(other) {
		return false
	}
	for i := range n {
		if string(n[i]) != string(other[i]) {
			return false
		}
	}
	return true
}

func (n Namespace) HasPrefix(prefix Namespace) bool {
	if len(prefix) > len(n) {
		return false
	}
	for i := range prefix {
		if string(n[i]) != string(prefix[i]) {
			return false
		}
	}
	return true
}

func cloneNamespace(n Namespace) Namespace {
	r := make(Namespace, len(n))
	for i := range n {
		r[i] = append([]byte(nil), n[i]...)
	}
	return r
}
