package http3

import (
	"io"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func appendHTTP3Varint(dst []byte, v uint64) ([]byte, error) {
	return wire.AppendVarInt(dst, v)
}

func decodeVarintBytes(b []byte) (uint64, int, error) {
	v, n, err := wire.ParseVarInt(b)
	if err != nil {
		return 0, 0, io.ErrUnexpectedEOF
	}
	return v, n, nil
}

func readVarint(r io.Reader) (uint64, error) {
	var data [8]byte
	if _, err := io.ReadFull(r, data[:1]); err != nil {
		return 0, err
	}
	n := 1 << (data[0] >> 6)
	if n > 1 {
		if _, err := io.ReadFull(r, data[1:n]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	v, _, err := wire.ParseVarInt(data[:n])
	return v, err
}

func writeVarint(w io.Writer, v uint64) error {
	var buf [8]byte
	b, err := wire.AppendVarInt(buf[:0], v)
	if err != nil {
		return err
	}
	return writeAllHTTP3(w, b)
}

// A Stream.Write can immediately send a packet. Coalesce short frames into
// one write, and avoid copying a potentially large body for long ones.
var inlineFrames = sync.Pool{New: func() any { return new([1536]byte) }}

func writeFrame(w io.Writer, typ uint64, payload []byte) error {
	const inline = 1024
	var dst []byte
	if len(payload) <= inline {
		store := inlineFrames.Get().(*[1536]byte)
		defer inlineFrames.Put(store)
		dst = store[:0]
	} else {
		dst = make([]byte, 0, 16)
	}
	buf, err := wire.AppendVarInt(dst, typ)
	if err != nil {
		return err
	}
	buf, err = wire.AppendVarInt(buf, uint64(len(payload)))
	if err != nil {
		return err
	}
	if len(payload) <= inline {
		return writeAllHTTP3(w, append(buf, payload...))
	}
	if err = writeAllHTTP3(w, buf); err != nil {
		return err
	}
	return writeAllHTTP3(w, payload)
}

func writeAllHTTP3(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

// writeResponseStart sends the implicit HEADERS and an already available
// DATA frame together. No waiting for the handler's next Write or return.
func writeResponseStart(w io.Writer, block, data []byte) error {
	if len(block)+len(data) > 1400 {
		if err := writeFrame(w, frameHeaders, block); err != nil {
			return err
		}
		return writeFrame(w, frameData, data)
	}
	store := inlineFrames.Get().(*[1536]byte)
	defer inlineFrames.Put(store)
	b := store[:0]
	for i, p := range [2][]byte{block, data} {
		typ := uint64(frameHeaders)
		if i == 1 {
			typ = frameData
		}
		// Frame types and both lengths are bounded above.
		b, _ = wire.AppendVarInt(b, typ)
		b, _ = wire.AppendVarInt(b, uint64(len(p)))
		b = append(b, p...)
	}
	return writeAllHTTP3(w, b)
}
