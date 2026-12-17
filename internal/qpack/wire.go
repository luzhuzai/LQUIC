package qpack

import (
	"errors"
	"io"

	"golang.org/x/net/http2/hpack"
)

const maxInt = 1<<62 - 1

// ErrValueTooLarge represents a single value outside the implementation's
// range. RFC 9204 §7.4 gives this a different scope from an invalid reference.
var ErrValueTooLarge = errors.New("qpack: integer or string exceeds decoding limit")

type reader interface {
	io.Reader
	io.ByteReader
}

func appendInt(dst []byte, pattern byte, bits uint, n uint64) []byte {
	mask := uint64(1)<<bits - 1
	if n < mask {
		return append(dst, pattern|byte(n))
	}
	dst = append(dst, pattern|byte(mask))
	n -= mask
	for n >= 128 {
		dst = append(dst, byte(n)|0x80)
		n >>= 7
	}
	return append(dst, byte(n))
}

func readInt(r io.ByteReader, first byte, bits uint) (uint64, error) {
	mask := uint64(1)<<bits - 1
	n := uint64(first) & mask
	if n < mask {
		return n, nil
	}
	for shift := uint(0); shift < 62; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v := uint64(b & 127)
		if v > (maxInt-n)>>shift {
			return 0, ErrValueTooLarge
		}
		n += v << shift
		if b&128 == 0 {
			return n, nil
		}
	}
	return 0, ErrValueTooLarge
}

// bits counts length bits only, excluding the Huffman bit.
func appendString(dst []byte, pattern byte, bits uint, s string) []byte {
	if n := hpack.HuffmanEncodeLength(s); n < uint64(len(s)) {
		dst = appendInt(dst, pattern|1<<bits, bits, n)
		return hpack.AppendHuffmanString(dst, s)
	}
	return append(appendInt(dst, pattern, bits, uint64(len(s))), s...)
}

func readString(r reader, first byte, bits uint, limit uint64) (string, error) {
	n, err := readInt(r, first, bits)
	if err != nil {
		return "", err
	}
	// A Huffman string can have up to 30 bits per decoded byte. Cap the
	// literal implementation limit independently of the modulo range.
	limit = min(limit, MaxFieldSectionSize)
	huffman := first&(1<<bits) != 0
	if (!huffman && n > MaxFieldSectionSize) || n > (30*MaxFieldSectionSize+7)/8 {
		return "", ErrValueTooLarge
	}
	if (!huffman && n > limit) || n > (30*limit+7)/8 {
		return "", ErrFieldSectionSize
	}
	// Read large literals incrementally. A length declaration alone must
	// not reserve several MiB for an incomplete field on each open stream.
	var data []byte
	if n <= 4096 {
		data = make([]byte, int(n))
		_, err = io.ReadFull(r, data)
	} else {
		data, err = io.ReadAll(io.LimitReader(r, int64(n)))
		if err == nil && uint64(len(data)) != n {
			err = io.ErrUnexpectedEOF
		}
	}
	if err != nil {
		return "", err
	}
	if !huffman {
		return string(data), nil
	}
	s, err := hpack.HuffmanDecodeToString(data)
	if len(s) > MaxFieldSectionSize {
		return "", ErrValueTooLarge
	}
	if uint64(len(s)) > limit {
		return "", ErrFieldSectionSize
	}
	return s, err
}

func readValue(r reader, limit uint64) (string, error) {
	b, err := r.ReadByte()
	if err != nil {
		return "", err
	}
	return readString(r, b, 7, limit)
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(b) {
			return io.ErrShortWrite
		}
		b = b[n:]
	}
	return nil
}
