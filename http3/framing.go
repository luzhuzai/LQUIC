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

const (
	maxInlineBody    = 1024
	maxInlineMessage = 1400 // QPACK block and body, excluding frame prefixes
)

type frameBuffer struct {
	data [maxInlineMessage + 16]byte
	n    int
}

var inlineFrames = sync.Pool{New: func() any { return new(frameBuffer) }}

// A Stream.Write can immediately send a packet. Coalesce short frames into
// one write, and avoid copying a potentially large body for long ones.
func writeFrame(w io.Writer, typ uint64, payload []byte) error {
	var dst []byte
	if len(payload) <= maxInlineBody {
		store := inlineFrames.Get().(*frameBuffer)
		defer inlineFrames.Put(store)
		dst = store.data[:0]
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
	if len(payload) <= maxInlineBody {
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

// prepareMessage reserves the payload directly after the frame prefixes so
// a request body can be read straight into its final position. Callers bound
// len(block)+size by maxInlineMessage, so all varints below fit in two bytes.
func prepareMessage(block []byte, size int) (*frameBuffer, []byte) {
	store := inlineFrames.Get().(*frameBuffer)
	b, _ := wire.AppendVarInt(store.data[:0], frameHeaders)
	b, _ = wire.AppendVarInt(b, uint64(len(block)))
	b = append(b, block...)
	if size > 0 {
		b, _ = wire.AppendVarInt(b, frameData)
		b, _ = wire.AppendVarInt(b, uint64(size))
	}
	store.n = len(b) + size
	return store, store.data[len(b):store.n]
}

// appendData completes a HEADERS-only buffer. The caller has reserved
// capacity for the declared response length and both frame prefixes.
func (b *frameBuffer) appendData(data []byte) {
	p, _ := wire.AppendVarInt(b.data[:b.n], frameData)
	p, _ = wire.AppendVarInt(p, uint64(len(data)))
	b.n = len(append(p, data...))
}

// Stream the implicit HEADERS and first DATA frame together without
// waiting for a subsequent Write or the handler to return.
func writeResponseStart(w io.Writer, block, data []byte) error {
	if len(block)+len(data) > maxInlineMessage {
		if err := writeFrame(w, frameHeaders, block); err != nil {
			return err
		}
		return writeFrame(w, frameData, data)
	}
	store, payload := prepareMessage(block, len(data))
	defer inlineFrames.Put(store)
	copy(payload, data)
	return writeAllHTTP3(w, store.data[:store.n])
}
