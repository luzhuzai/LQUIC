package http3

import (
	"bytes"
	"io"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// StaticBody is a snapshot for repeatedly serving a resident resource.
// The zero value is empty. A body can be opened concurrently. A transmission
// may retain the snapshot until its last outstanding data has been retired,
// even after the handler returns. Prefer ordinary streaming for transient
// responses and caches that require immediate eviction.
type StaticBody struct {
	data []byte
}

// NewStaticBody copies p once. The caller may change p after it returns.
func NewStaticBody(p []byte) StaticBody {
	return StaticBody{data: bytes.Clone(p)}
}

// Size returns the snapshot's length in bytes.
func (b StaticBody) Size() int64 { return int64(len(b.data)) }

// Open returns an independent cursor that also implements io.ReaderAt and
// io.WriterTo. Use io.Copy to a server ResponseWriter to share large body
// slices with the HTTP/3 retransmission queue. Other writers, including
// middleware wrappers, receive copies through the usual streaming path.
func (b StaticBody) Open() io.ReadSeekCloser {
	r := new(staticReader)
	r.src.Reset(b.data)
	return r
}

// Keep bytes.Reader private. Its WriteTo passes the backing array directly
// to the destination, which is only safe for our concrete response writer.
type staticReader struct {
	src bytes.Reader
}

func (r *staticReader) Read(p []byte) (int, error) { return r.src.Read(p) }
func (r *staticReader) ReadAt(p []byte, off int64) (int, error) {
	return r.src.ReadAt(p, off)
}
func (r *staticReader) Seek(offset int64, whence int) (int64, error) {
	return r.src.Seek(offset, whence)
}
func (r *staticReader) Close() error { r.src.Reset(nil); return nil }

func (r *staticReader) WriteTo(dst io.Writer) (int64, error) {
	if w, ok := dst.(*responseWriter); ok {
		return r.src.WriteTo(staticSink{w})
	}
	// Expose neither the backing reader nor its WriteTo to a destination's
	// ReaderFrom. Use a temporary cursor so a short write cannot consume
	// bytes that CopyBuffer has only read ahead.
	buf := responseBuffers.Get().(*[32 << 10]byte)
	defer responseBuffers.Put(buf)
	src := r.src
	n, err := io.CopyBuffer(copySink{dst}, struct{ io.Reader }{&src}, buf[:])
	_, _ = r.src.Seek(n, io.SeekCurrent)
	return n, err
}

// Give an unknown writer only the occupied prefix of the scratch block.
// Its unused tail may contain bytes from an earlier response.
type copySink struct{ dst io.Writer }

func (s copySink) Write(p []byte) (int, error) {
	return s.dst.Write(p[:len(p):len(p)])
}

type staticSink struct{ w *responseWriter }

func (s staticSink) Write(p []byte) (int, error) {
	// Keep small responses on the existing inline HEADERS+DATA path.
	return s.w.write(p, nil, len(p) > maxInlineBody)
}

// Send a single DATA frame. Only payload bytes count towards WriteTo's
// return value, including a partial body terminated by a stream error.
func writeStaticData(stream *transport.Stream, p []byte) (int, error) {
	var prefix [9]byte
	prefix[0] = frameData
	h, err := appendHTTP3Varint(prefix[:1], uint64(len(p)))
	if err != nil {
		return 0, err
	}
	if _, err := stream.Write(h); err != nil {
		return 0, err
	}
	return transport.WriteStatic(stream, p)
}
