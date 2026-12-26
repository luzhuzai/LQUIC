package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"golang.org/x/net/http/httpguts"
)

// A handler may replace fields on its request. Keep the original values
// used for response framing and push without duplicating an entire Request.
// Only CONNECT needs the original context and headers for capsule checks.
type responseRequest struct {
	Method, Host, RemoteAddr string
	URL                      *url.URL
	TLS                      *tls.ConnectionState
	connect                  *http.Request
}

func (w *responseWriter) handlerRequest(req *http.Request, ctx context.Context) *http.Request {
	w.req = responseRequest{Method: req.Method, Host: req.Host, RemoteAddr: req.RemoteAddr, URL: req.URL, TLS: req.TLS}
	if req.Method == http.MethodConnect {
		w.req.connect = req
		return req.WithContext(ctx)
	}
	// The decoded request has not yet been published to the handler.
	*req = *req.WithContext(ctx)
	return req
}

// responseWriter snapshots headers at commit time. A complete short write
// can wait for finish to include FIN. Flush and streaming writes stay live.
type responseWriter struct {
	neverIndex        neverIndexSet
	peer              *peerControlState
	stream            *transport.Stream
	req               responseRequest
	header            http.Header
	trailers          http.Header
	pending           *frameBuffer
	status            int
	expected, written int64
	err               error
	push              bool
	expect            *continueReader
	readDeadline      *handlerDeadline
	writeDeadline     handlerDeadline
}

func (w *responseWriter) Header() http.Header { return w.header }

func bodyAllowed(code int) bool {
	return code >= 200 && code != http.StatusNoContent && code != http.StatusResetContent && code != http.StatusNotModified
}

func trailersAllowed(code int) bool {
	return code >= 200 && code != http.StatusNoContent && code != http.StatusNotModified
}

func validStatus(code int) bool {
	return code >= 100 && code <= 599 && code != http.StatusSwitchingProtocols
}

// Content-Length is metadata on HEAD and 304, forbidden on 1xx and 204
// and constrained to zero on 205 (RFC 9110 Sections 8.6 and 15.3.6).
func responseLength(h http.Header, status int) (int64, error) {
	length, err := contentLength(h)
	if err != nil {
		return -1, err
	}
	if (status < 200 || status == http.StatusNoContent) && length >= 0 || status == http.StatusResetContent && length > 0 {
		return -1, errors.New("http3: content-length forbidden for response status")
	}
	if !trailersAllowed(status) && len(h.Values("Trailer")) > 0 {
		return -1, errors.New("http3: trailer forbidden for response status")
	}
	return length, nil
}

// Canonicalize before looking up framing and trailer fields. Applications
// can populate http.Header directly with differently cased keys.
func responseSnapshot(h http.Header) http.Header {
	snapshot := make(http.Header, len(h))
	for name, values := range h {
		if !strings.HasPrefix(name, http.TrailerPrefix) {
			key := http.CanonicalHeaderKey(name)
			snapshot[key] = append(snapshot[key], values...)
		}
	}
	return snapshot
}

// The encoder consumes the header synchronously. A private copy is needed
// only when normalizing names, stripping fields or collapsing duplicate lengths.
func canEncodeDirectly(h http.Header) bool {
	if len(h["Content-Length"]) > 1 || len(h["Trailer"]) > 0 {
		return false
	}
	for name := range h {
		if strings.HasPrefix(name, http.TrailerPrefix) || http.CanonicalHeaderKey(name) != name {
			return false
		}
	}
	return true
}

func stripTrailers(h http.Header) {
	trailers, _ := declaredTrailers(h)
	for name := range trailers {
		h.Del(name)
	}
	h.Del("Trailer")
}

func tunnelHeaders(h http.Header) http.Header {
	snapshot := responseSnapshot(h)
	snapshot.Del("Content-Length")
	stripTrailers(snapshot)
	return snapshot
}

func (w *responseWriter) WriteHeader(status int) {
	w.writeHeader(status, nil, false)
}

func (w *responseWriter) writeHeader(status int, first []byte, finishing bool) {
	if w.err = w.writeDeadline.err(w.err); w.err != nil {
		return
	}
	if w.expect != nil {
		w.expect.mu.Lock()
		defer w.expect.mu.Unlock()
		if w.expect.err != nil {
			w.err = w.expect.err
		}
		if status == http.StatusContinue && w.expect.sent {
			return
		}
		if status == http.StatusContinue || status >= 200 {
			w.expect.sent = true
		}
	}
	if w.err != nil || w.status != 0 {
		return
	}
	if !validStatus(status) {
		w.err = errors.New("http3: invalid response status")
		return
	}
	h := w.header
	direct := trailersAllowed(status) && !isTunnel(w.req.connect, status) && canEncodeDirectly(h)
	if !direct {
		h = responseSnapshot(h)
	}
	if w.err = checkCapsuleHeaders(w.req.connect, h, status); w.err != nil {
		return
	}
	if status < 200 || status == http.StatusNoContent || isTunnel(w.req.connect, status) {
		h.Del("Content-Length")
	}
	if !trailersAllowed(status) || isTunnel(w.req.connect, status) {
		stripTrailers(h)
	}
	if status >= 200 {
		w.status = status
		if len(h["Trailer"]) > 0 {
			w.trailers, w.err = declaredTrailers(h)
			if w.err != nil {
				return
			}
			for name := range w.trailers {
				h.Del(name)
			}
		}
		w.expected, w.err = responseLength(h, status)
		if w.err != nil {
			return
		}
	}
	// A short fixed-size GET can also start with an explicit WriteHeader.
	// Only hold the encoded headers if the peer has finished its request.
	// An active upload can depend on seeing the response before it continues.
	holdHeaders := !finishing && len(first) == 0 && status == http.StatusOK &&
		w.expected > 0 && w.expected <= maxInlineBody && direct && w.expect == nil &&
		!w.push && w.req.Method == http.MethodGet && transport.ReadEnded(w.stream)
	if (!finishing && len(first) == 0 && !holdHeaders) || len(first) > maxInlineBody || status != http.StatusOK ||
		w.req.Method == http.MethodHead || w.req.Method == http.MethodConnect ||
		(w.expected >= 0 && int64(len(first)) > w.expected) {
		w.err = w.peer.writeMarkedResponse(w.stream, h, status, w.neverIndex)
		return
	}
	block, err := w.peer.encodeResponse(w.stream, h, status, w.neverIndex)
	if err != nil {
		w.err = err
		return
	}
	// Content-Length alone does not preclude a late TrailerPrefix
	// field. Wait for the handler to return before committing FIN.
	complete := int64(len(first)) == w.expected || finishing && w.expected < 0
	if holdHeaders && len(block)+int(w.expected) <= maxInlineMessage {
		w.pending, _ = prepareMessage(block, 0)
	} else if direct && complete && w.expect == nil && !w.push && len(block)+len(first) <= maxInlineMessage {
		var payload []byte
		w.pending, payload = prepareMessage(block, len(first))
		copy(payload, first)
	} else if len(first) == 0 {
		w.err = writeFrame(w.stream, frameHeaders, block)
	} else {
		w.err = writeResponseStart(w.stream, block, first)
	}
	if w.err == nil {
		w.written = int64(len(first))
	}
}

func (w *responseWriter) flushPending(final bool) error {
	if err := w.writeDeadline.err(w.err); err != nil {
		return err
	}
	if b := w.pending; b != nil {
		if final {
			_, w.err = w.stream.WriteFinal(b.data[:b.n])
		} else {
			w.err = writeAllHTTP3(w.stream, b.data[:b.n])
		}
		inlineFrames.Put(b)
		w.pending = nil
	}
	return w.writeDeadline.err(w.err)
}

func (w *responseWriter) FlushError() error {
	if w.status == 0 {
		w.WriteHeader(http.StatusOK)
	}
	return w.flushPending(false)
}
func (w *responseWriter) Flush() { _ = w.FlushError() }

func (w *responseWriter) Write(data []byte) (int, error) {
	return w.write(data, nil, nil, false)
}

var responseBuffers = sync.Pool{New: func() any { return new([32 << 10]byte) }}

// ReadFrom lets io.Copy and http.ServeContent read directly behind room for
// a DATA header. Each successful read is submitted immediately as one stream
// write, even if the source pauses or fails before supplying another chunk.
func (w *responseWriter) ReadFrom(r io.Reader) (int64, error) {
	lr, _ := r.(*io.LimitedReader)
	var small *[dataFramePrefix + maxInlineBody]byte
	var chunk *wire.SendChunk
	defer func() {
		if chunk != nil {
			chunk.Release()
		}
		if small != nil {
			smallBodyBuffers.Put(small)
		}
	}()
	var storage []byte
	var total int64
	for empty := 0; ; {
		if storage == nil {
			if lr != nil && lr.N <= 0 {
				return total, nil
			}
			if lr != nil && lr.N <= maxInlineBody {
				small = smallBodyBuffers.Get().(*[dataFramePrefix + maxInlineBody]byte)
				clear(small[:])
				storage = small[:]
			} else {
				chunk = wire.AcquireChunk()
				storage = chunk.Bytes()
			}
		}
		buf := storage[dataFramePrefix:]
		n, err := r.Read(buf)
		if n < 0 || n > len(buf) {
			return total, errors.New("http3: invalid response body read count")
		}
		if n > 0 {
			empty = 0
			// Short reads do not pin an entire chunk through recovery.
			var publish *wire.SendChunk
			if chunk != nil && n >= len(buf)/2 {
				publish = chunk
			}
			written, e := w.write(buf[:n], storage, publish, false)
			total += int64(written)
			if e != nil {
				return total, e
			}
			// A complete fixed-length write may still be buffered. The
			// source can pause before reporting EOF, so deliver the body
			// before pulling again. An exhausted CopyN limit cannot block.
			if w.pending != nil && err == nil && (lr == nil || lr.N > 0) {
				if e := w.flushPending(false); e != nil {
					return total, e
				}
			}
			if publish != nil {
				// No reads into this storage after publication, even if
				// the stream was only partially admitted before returning.
				chunk, storage = nil, nil
				publish.Release()
				if err == nil && lr != nil && lr.N > maxInlineBody && w.req.Method != http.MethodHead {
					if w.err = transport.WaitReadAhead(w.stream); w.err != nil {
						return total, w.writeDeadline.err(w.err)
					}
				}
			}
		} else if err == nil {
			empty++
			if empty >= 100 {
				return total, io.ErrNoProgress
			}
		}
		if err == io.EOF {
			return total, nil
		}
		if err != nil {
			return total, err
		}
	}
}

func (w *responseWriter) write(data, storage []byte, chunk *wire.SendChunk, static bool) (int, error) {
	if err := w.writeDeadline.err(w.err); err != nil {
		return 0, err
	}
	if w.status == 0 {
		if _, ok := w.header["Content-Type"]; !ok && w.header.Get("Content-Encoding") == "" && len(data) > 0 && w.req.Method != http.MethodConnect {
			w.header.Set("Content-Type", http.DetectContentType(data))
		}
		w.writeHeader(http.StatusOK, data, false)
		if w.written > 0 {
			return len(data), nil
		}
	}
	if err := w.writeDeadline.err(w.err); err != nil {
		return 0, err
	}
	if !bodyAllowed(w.status) && !isTunnel(w.req.connect, w.status) {
		return 0, http.ErrBodyNotAllowed
	}
	if w.req.Method == http.MethodHead {
		return len(data), nil
	}
	if w.expected >= 0 && int64(len(data)) > w.expected-w.written {
		return 0, http.ErrContentLength
	}
	if len(data) == 0 {
		return 0, nil
	}
	if b := w.pending; b != nil {
		// Only an explicit HEADERS-only buffer can have remaining length.
		// A partial write starts streaming immediately. A complete body
		// waits for Flush, a push promise, trailers or the handler return.
		b.appendData(data)
		if int64(len(data)) < w.expected {
			w.err = w.flushPending(false)
		}
	} else if chunk != nil {
		frame := prependDataFrame(storage, len(data))
		end := dataFramePrefix + len(data)
		n, err := transport.WriteChunk(w.stream, chunk, end-len(frame), end)
		w.err = err
		n = max(0, n-(len(frame)-len(data)))
		w.written += int64(n)
		return n, w.writeDeadline.err(w.err)
	} else if static {
		var n int
		n, w.err = writeStaticData(w.stream, data)
		w.written += int64(n)
		return n, w.writeDeadline.err(w.err)
	} else if storage != nil {
		w.err = writeAllHTTP3(w.stream, prependDataFrame(storage, len(data)))
	} else {
		w.err = writeFrame(w.stream, frameData, data)
	}
	if w.err != nil {
		return 0, w.writeDeadline.err(w.err)
	}
	w.written += int64(len(data))
	return len(data), nil
}

func (w *responseWriter) finish() error {
	if w.status == 0 {
		w.writeHeader(http.StatusOK, nil, true)
	}
	if err := w.writeDeadline.err(w.err); err != nil {
		return err
	}
	if w.req.Method != http.MethodHead && bodyAllowed(w.status) && w.expected >= 0 && w.expected != w.written {
		return io.ErrUnexpectedEOF
	}
	if isTunnel(w.req.connect, w.status) || !trailersAllowed(w.status) {
		return w.stream.Close()
	}
	for name, values := range w.header {
		if strings.HasPrefix(name, http.TrailerPrefix) {
			if w.trailers == nil {
				w.trailers = make(http.Header)
			}
			w.trailers[strings.TrimPrefix(name, http.TrailerPrefix)] = values
			continue
		}
		if len(w.trailers) == 0 {
			continue
		}
		key := http.CanonicalHeaderKey(name)
		if _, declared := w.trailers[key]; declared {
			w.trailers[key] = append(w.trailers[key], values...)
		}
	}
	if w.pending != nil {
		final := len(w.trailers) == 0
		if err := w.flushPending(final); err != nil || final {
			return err
		}
	}
	if err := w.peer.writeTrailers(w.stream, w.trailers); err != nil {
		return err
	}
	return w.stream.Close()
}

func (s *Server) runHandler(stream *transport.Stream, req *http.Request, peer *peerControlState, push bool) {
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	defer req.Body.Close()
	stop := stream.AfterAbort(cancel)
	defer stop()
	w := &responseWriter{peer: peer, stream: stream, header: make(http.Header), push: push}
	if body, ok := req.Body.(*messageBody); ok {
		// Decide before the handler can race Read with Close. An unread
		// body, trailers, reset or an outstanding length still require
		// normal cancellation even if the peer has stopped sending.
		body.headersFinal = !body.tunnel && body.expected <= 0 && transport.ReadEOF(stream)
		w.readDeadline = body.deadline
		defer w.readDeadline.stop()
	}
	defer w.writeDeadline.stop()
	if s.ReadBodyTimeout > 0 {
		_ = w.SetReadDeadline(time.Now().Add(s.ReadBodyTimeout))
	}
	if s.WriteTimeout > 0 {
		_ = w.SetWriteDeadline(time.Now().Add(s.WriteTimeout))
	}
	defer func() {
		if w.pending != nil {
			inlineFrames.Put(w.pending)
		}
		if recovered := recover(); recovered != nil {
			if recovered != http.ErrAbortHandler && s.QUICConfig != nil && s.QUICConfig.Logger != nil {
				s.QUICConfig.Logger.ErrorContext(ctx, "lquic HTTP/3 handler panic")
			}
			_ = stream.CancelWrite(errInternal)
		}
	}()
	handler := s.handler()
	if req.Method == http.MethodConnect {
		handler = s.ConnectHandler
	}
	req = w.handlerRequest(req, ctx)
	if w.prepareContinue(req) {
		handler.ServeHTTP(w, req)
		transport.TraceHandlerDone(stream)
	}
	if err := w.finish(); err != nil {
		if s.QUICConfig != nil && s.QUICConfig.Logger != nil {
			s.QUICConfig.Logger.DebugContext(ctx, "lquic HTTP/3 response failed")
		}
		_ = stream.CancelWrite(errInternal)
	}
}

type dateHeader struct {
	second int64
	value  string
}

var currentDate atomic.Pointer[dateHeader]

// HTTP dates have one-second resolution. Check the wall clock on every
// response so jumps in either direction do not serve a stale Date.
func responseDate(now time.Time) string {
	if cached := currentDate.Load(); cached != nil && cached.second == now.Unix() {
		return cached.value
	}
	value := now.UTC().Format(http.TimeFormat)
	currentDate.Store(&dateHeader{now.Unix(), value})
	return value
}

func (p *peerControlState) encodeResponse(stream *transport.Stream, h http.Header, status int, names neverIndexSet) ([]byte, error) {
	var scratch [12]qpack.HeaderField
	fields, err := responseFields(h, status, scratch[:0])
	if err != nil {
		return nil, err
	}
	names.apply(fields)
	return p.encodeFields(stream, fields)
}

func responseFieldName(name string) string {
	if lower := serverWireNames[name]; lower != "" {
		return lower
	}
	if !httpguts.ValidHeaderFieldName(name) {
		return ""
	}
	lower := strings.ToLower(name)
	if forbiddenLowerHeader(lower) {
		return ""
	}
	return lower
}

func responseFields(h http.Header, status int, fields []qpack.HeaderField) ([]qpack.HeaderField, error) {
	if !validStatus(status) {
		return nil, errors.New("http3: invalid response status")
	}
	if cap(fields) < len(h)+2 {
		fields = make([]qpack.HeaderField, 0, len(h)+2)
	}
	value := "200"
	if status != http.StatusOK {
		value = strconv.Itoa(status)
	}
	fields = append(fields, qpack.HeaderField{Name: ":status", Value: value})
	hasDate := false
	for name, values := range h {
		lower := responseFieldName(name)
		if lower == "" {
			return nil, errors.New("http3: invalid response header name")
		}
		for _, v := range values {
			if !validValue(v) {
				return nil, errors.New("http3: invalid response header value")
			}
			hasDate = hasDate || lower == "date" && v != ""
			fields = append(fields, qpack.HeaderField{Name: lower, Value: v})
		}
	}
	if status >= 200 && !hasDate {
		fields = append(fields, qpack.HeaderField{Name: "date", Value: responseDate(time.Now())})
	}
	return fields, nil
}
