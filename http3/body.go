package http3

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"reflect"
	"strconv"
	"strings"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"golang.org/x/net/http/httpguts"
)

const (
	errNoError           = 0x100
	errGeneralProtocol   = 0x101
	errInternal          = 0x102
	errExcessiveLoad     = 0x107
	errID                = 0x108
	errRequestRejected   = 0x10b
	errRequestCanceled   = 0x10c
	errRequestIncomplete = 0x10d
	frameCancelPush      = 0x3
	framePushPromise     = 0x5
	frameGoAway          = 0x7
	frameMaxPushID       = 0xd
)

func (p *peerControlState) unexpected(typ uint64) error {
	err := fmt.Errorf("http3: unexpected frame type %#x", typ)
	p.fail(errFrameUnexpected, err)
	return err
}

func (p *peerControlState) frameError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		err = io.ErrUnexpectedEOF
		p.fail(errFrame, err)
	}
	return err
}

// nextFrame handles extension frames without allocating a buffer for the
// entire payload. Only DATA and HEADERS are returned to the message reader.
func (p *peerControlState) nextFrame(stream *transport.Stream, first *uint64) (uint64, uint64, error) {
	return p.nextMessageFrame(stream, first, false)
}

func (p *peerControlState) nextMessageFrame(stream *transport.Stream, first *uint64, tunnel bool) (uint64, uint64, error) {
	for {
		var typ uint64
		var err error
		if first != nil {
			typ = *first
			first = nil
		} else {
			typ, err = transport.ReadVarInt(stream)
			if err != nil {
				if err == io.EOF {
					return 0, 0, err
				}
				return 0, 0, p.frameError(err)
			}
		}
		if typ == wtBidiStreamType && p.supportsWebTransport() {
			return 0, 0, p.unexpected(typ)
		}
		n, err := transport.ReadVarInt(stream)
		if err != nil {
			return 0, 0, p.frameError(err)
		}
		switch typ {
		case frameHeaders, frameData:
			return typ, n, nil
		case framePushPromise:
			if tunnel || !p.isClient || stream.ID()%4 != 0 {
				return 0, 0, p.unexpected(typ)
			}
			if err = p.receivePromise(stream, n); err != nil {
				return 0, 0, err
			}
		case 0x2, frameCancelPush, frameSettings, 0x6, frameGoAway, 0x8, 0x9, frameMaxPushID, framePriorityUpdateRequest, framePriorityUpdatePush:
			return 0, 0, p.unexpected(typ)
		default:
			if _, err = io.CopyN(io.Discard, stream, int64(n)); err != nil {
				return 0, 0, p.frameError(err)
			}
		}
	}
}

func (p *peerControlState) readFields(stream *transport.Stream, n uint64, scratch []qpack.HeaderField) ([]qpack.HeaderField, error) {
	fields, err := p.decoder.DecodeStreamInto(scratch, stream.ID(), stream, n, func(subscribe bool) <-chan struct{} {
		return transport.ReadAbortSignal(stream, subscribe)
	})
	if err != nil {
		return nil, p.fieldError(stream, err)
	}
	return fields, nil
}

func (p *peerControlState) readHeaders(stream *transport.Stream, first *uint64, scratch []qpack.HeaderField) ([]qpack.HeaderField, error) {
	typ, n, err := p.nextFrame(stream, first)
	if err != nil {
		return nil, err
	}
	if typ != frameHeaders {
		return nil, p.unexpected(typ)
	}
	return p.readFields(stream, n, scratch)
}

// Decoding can re-enter the response reader for pushed streams. Lease one
// small section at a time and drop all field references before returning it.
var responseSections = sync.Pool{New: func() any { return new([8]qpack.HeaderField) }}

// Bound interim responses separately from QPACK's per-section size limit.
// A peer can otherwise keep an exchange open with a stream of small hints.
const maxInterimResponses = 32

// Retain only decoded metadata between sections and during body delivery.
func (p *peerControlState) readResponseHead(stream *transport.Stream, req *http.Request) (*http.Response, neverIndexSet, error) {
	scratch := responseSections.Get().(*[8]qpack.HeaderField)
	defer func() {
		clear(scratch[:])
		responseSections.Put(scratch)
	}()
	fields, err := p.readHeaders(stream, nil, scratch[:])
	if err == io.EOF {
		return nil, nil, io.ErrUnexpectedEOF // no final response
	}
	if err != nil {
		return nil, nil, err
	}
	resp, err := decodeResponse(req, fields)
	if err != nil {
		_ = stream.CancelRead(errMessage)
		if stream.ID()%4 == 0 {
			_ = stream.CancelWrite(errMessage)
		}
		return nil, nil, err
	}
	if resp.StatusCode < 200 {
		return resp, nil, nil
	}
	return resp, decodedNeverIndex(fields), nil
}

func (p *peerControlState) readResponse(stream *transport.Stream, req *http.Request, received100 ...func()) (*http.Response, error) {
	for count := 0; ; count++ {
		resp, sensitive, err := p.readResponseHead(stream, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 200 {
			if count >= maxInterimResponses {
				_ = stream.CancelRead(errExcessiveLoad)
				if stream.ID()%4 == 0 {
					_ = stream.CancelWrite(errExcessiveLoad)
				}
				return nil, errors.New("http3: too many informational responses")
			}
			if trace := httptrace.ContextClientTrace(req.Context()); trace != nil {
				if trace.Got100Continue != nil && resp.StatusCode == 100 {
					trace.Got100Continue()
				}
				if trace.Got1xxResponse != nil {
					if err := trace.Got1xxResponse(resp.StatusCode, textproto.MIMEHeader(resp.Header)); err != nil {
						return nil, err
					}
				}
			}
			if resp.StatusCode == http.StatusContinue && len(received100) > 0 && received100[0] != nil {
				received100[0]()
				received100 = nil
			}
			continue
		}
		state := p.tlsState
		resp.TLS = &state
		length := resp.ContentLength
		if req.Method == http.MethodHead || !bodyAllowed(resp.StatusCode) && !isTunnel(req, resp.StatusCode) {
			length = 0
		}
		resp.Body = &messageBody{
			peer: p, stream: stream, trailers: resp.Trailer, expected: length,
			neverIndex: sensitive,
			tunnel:     isTunnel(req, resp.StatusCode), noTrailers: !trailersAllowed(resp.StatusCode),
		}
		return resp, nil
	}
}

func contentLength(h http.Header) (int64, error) {
	values := h["Content-Length"]
	if len(values) == 0 {
		return -1, nil
	}
	for _, v := range values {
		if v != values[0] || v == "" || strings.Trim(v, "0123456789") != "" {
			return -1, errors.New("http3: invalid content-length")
		}
	}
	length, err := strconv.ParseInt(values[0], 10, 64)
	if err != nil {
		return -1, errors.New("http3: content-length exceeds supported range")
	}
	if len(values) > 1 {
		// RFC 9110 Section 8.6 forbids forwarding duplicate field lines.
		h.Set("Content-Length", values[0])
	}
	return length, nil
}

func validTrailerName(name string) bool {
	return httpguts.ValidHeaderFieldName(name) && !isForbiddenHeader(name) && httpguts.ValidTrailerHeader(name)
}

func parseTrailerDeclaration(value string, trailers http.Header) bool {
	for name := range strings.SplitSeq(value, ",") {
		name = strings.Trim(name, " \t")
		if name == "" { // RFC 9110 Section 5.6.1.2
			continue
		}
		if !validTrailerName(name) {
			return false
		}
		if trailers != nil {
			trailers[http.CanonicalHeaderKey(name)] = nil
		}
	}
	return true
}

func declaredTrailers(h http.Header) (http.Header, error) {
	trailers := make(http.Header)
	for _, v := range h["Trailer"] {
		if !parseTrailerDeclaration(v, trailers) {
			return nil, errors.New("http3: invalid trailer declaration")
		}
	}
	return trailers, nil
}

// messageBody never reads beyond the current DATA frame into caller storage.
// Only the goroutine doing Read mutates framing state. Close can interrupt it.
type messageBody struct {
	neverIndex     neverIndexSet
	deadline       *handlerDeadline
	clientContext  context.Context
	peer           *peerControlState
	stream         *transport.Stream
	trailers       http.Header
	expected, read int64
	remaining      uint64
	headersFinal   bool
	trailersSeen   bool
	noTrailers     bool
	tunnel         bool
	finishOnce     sync.Once
	onFinish       func(code uint64)
	done           bool
}

func (b *messageBody) finish(code uint64) {
	b.finishOnce.Do(func() {
		if code != 0 {
			_ = b.stream.CancelRead(code)
			if err := b.peer.decoder.Cancel(b.stream.ID()); err != nil {
				b.peer.fail(errClosedCriticalStream, err)
			}
		}
		if b.deadline != nil {
			b.deadline.stop()
		}
		// A retained, closed body need not keep the exchange or uploader.
		if finish := b.onFinish; finish != nil {
			b.onFinish = nil
			finish(code)
		}
	})
}
func (b *messageBody) Close() error {
	code := uint64(errRequestCanceled)
	if !b.peer.isClient {
		code = errNoError
		if b.headersFinal {
			// Every field section was decoded before dispatch. Closing
			// an unread empty request is equivalent to observing EOF.
			code = 0
		}
	}
	b.finish(code)
	return nil
}

func (b *messageBody) Read(dst []byte) (n int, err error) {
	if err = b.deadline.err(nil); err != nil {
		return 0, err
	}
	if b.done {
		return 0, io.EOF
	}
	if len(dst) == 0 {
		return 0, nil
	}
	defer func() {
		if err == nil {
			return
		}
		b.done = true
		err = b.deadline.err(err)
		if b.clientContext != nil && b.clientContext.Err() != nil {
			err = b.clientContext.Err()
			b.finish(errRequestCanceled)
		} else if err == io.EOF {
			b.finish(0)
		} else if b.deadline.err(nil) != nil {
			b.finish(errRequestCanceled)
		} else {
			b.finish(errMessage)
		}
	}()
	for b.remaining == 0 {
		typ, size, e := b.peer.nextMessageFrame(b.stream, nil, b.tunnel)
		if e == io.EOF && b.expected >= 0 && b.read != b.expected {
			return 0, b.malformed(io.ErrUnexpectedEOF)
		}
		if e != nil {
			return 0, e
		}
		if b.trailersSeen || b.tunnel && typ != frameData {
			return 0, b.peer.unexpected(typ)
		}
		if typ == frameData {
			if b.expected >= 0 && int64(size) > b.expected-b.read {
				return 0, b.malformed(errors.New("http3: DATA exceeds content-length"))
			}
			b.remaining = size
			continue
		}
		fields, e := b.peer.readFields(b.stream, size, nil)
		if e != nil {
			return 0, e
		}
		if b.noTrailers {
			return 0, b.malformed(errors.New("http3: response cannot carry trailers"))
		}
		if b.expected >= 0 && b.read != b.expected {
			return 0, b.malformed(io.ErrUnexpectedEOF)
		}
		for _, f := range fields {
			if !validFieldName(f.Name) || !validTrailerName(f.Name) || !validValue(f.Value) {
				return 0, b.malformed(errors.New("http3: invalid trailer"))
			}
		}
		// Expose the section only after every field passed validation.
		for _, f := range fields {
			b.trailers.Add(f.Name, f.Value)
		}
		b.trailersSeen = true
	}
	if uint64(len(dst)) > b.remaining {
		dst = dst[:b.remaining]
	}
	n, err = transport.ReadData(b.stream, dst)
	b.remaining -= uint64(n)
	b.read += int64(n)
	if err == io.EOF {
		err = b.peer.frameError(err)
	}
	return n, err
}

func (b *messageBody) malformed(err error) error {
	// CancelRead alone does not signal a stream error if the peer has
	// already sent its FIN. Abort the other half of a request stream too.
	if b.stream.ID()%4 == 0 {
		_ = b.stream.CancelWrite(errMessage)
	}
	return err
}

func isTrailersTE(v string) bool {
	return len(v) == len("trailers") && strings.EqualFold(v, "trailers")
}

func validValue(v string) bool {
	// OWS is forbidden only at the edges. Interior tabs and obs-text
	// still use the ordinary HTTP field value rules.
	if len(v) > 0 && (v[0] == ' ' || v[0] == '\t' || v[len(v)-1] == ' ' || v[len(v)-1] == '\t') {
		return false
	}
	return httpguts.ValidHeaderFieldValue(v)
}

func (p *peerControlState) writeTrailers(stream *transport.Stream, h http.Header) error {
	var fields []qpack.HeaderField
	for name, values := range h {
		lower := strings.ToLower(name)
		if !validTrailerName(name) {
			return fmt.Errorf("http3: invalid trailer %q", name)
		}
		for _, v := range values {
			if !validValue(v) {
				return fmt.Errorf("http3: invalid trailer value for %q", name)
			}
			// A trailer can be forwarded after the message metadata was
			// copied by an intermediary. Preserve privacy on every hop.
			fields = append(fields, qpack.HeaderField{Name: lower, Value: v, NeverIndex: true})
		}
	}
	if len(fields) == 0 {
		return nil
	}
	return p.writeFields(stream, fields)
}

var smallBodyBuffers = sync.Pool{New: func() any { return new([dataFramePrefix + maxInlineBody]byte) }}

// Reserve a byte for DATA and at most four bytes for its length.
// Frame each read immediately, including short reads from a streaming body.
const (
	dataFramePrefix = 5
	uploadChunk     = 16 << 10
)

var requestBuffers = sync.Pool{New: func() any { return new([dataFramePrefix + uploadChunk]byte) }}

func prependDataFrame(storage []byte, n int) []byte {
	start := dataFramePrefix - 1 - wire.VarIntLen(uint64(n))
	header := storage[start:start]
	header, _ = wire.AppendVarInt(header, frameData)
	_, _ = wire.AppendVarInt(header, uint64(n))
	return storage[start : dataFramePrefix+n]
}

// Snapshot only the fields used by the asynchronous uploader. Trailer
// values remain live until the body reader reaches EOF.
type requestUpload struct {
	Body          io.ReadCloser
	ContentLength int64
	Trailer       http.Header
}

// http.NewRequest wraps bytes.Buffer, bytes.Reader and strings.Reader with
// io.NopCloser. As in net/http, check the exact wrapper and reader types.
// A Content-Length, GetBody or WriterTo alone cannot rule out a blocking
// Read. Fall back to streaming if the wrapper representation ever changes.
var memoryBodyWrapper = reflect.TypeOf(io.NopCloser((*bytes.Reader)(nil)))

func memoryReader(body io.ReadCloser, size int64) io.WriterTo {
	if body == nil {
		return nil
	}
	v := reflect.ValueOf(body)
	if v.Type() != memoryBodyWrapper || v.Kind() != reflect.Struct || v.NumField() != 1 || !v.Field(0).CanInterface() {
		return nil
	}
	switch r := v.Field(0).Interface().(type) {
	case *bytes.Buffer:
		if r != nil && int64(r.Len()) == size {
			return r
		}
	case *bytes.Reader:
		if r != nil && int64(r.Len()) == size {
			return r
		}
	case *strings.Reader:
		if r != nil && int64(r.Len()) == size {
			return r
		}
	}
	return nil
}

func canInlineRequest(req *http.Request, block []byte) bool {
	if req.Method == http.MethodConnect || len(req.Trailer) != 0 || len(block) > maxInlineMessage {
		return false
	}
	for name := range req.Header {
		if strings.EqualFold(name, "Expect") || strings.EqualFold(name, "Trailer") {
			return false
		}
	}
	if req.Body == nil || req.Body == http.NoBody {
		return req.ContentLength <= 0
	}
	if req.ContentLength <= 0 || req.ContentLength > maxInlineBody || len(block)+int(req.ContentLength) > maxInlineMessage {
		return false
	}
	return memoryReader(req.Body, req.ContentLength) != nil
}

func prepareRequest(block []byte, req requestUpload) (*frameBuffer, error) {
	size := int(max(0, req.ContentLength))
	store, payload := prepareMessage(block, size)
	if size > 0 {
		if _, err := io.ReadFull(req.Body, payload); err != nil {
			inlineFrames.Put(store)
			return nil, err
		}
	}
	return store, nil
}

// An exact-length byte source can stream one DATA frame directly to the
// QUIC writer. strings.Reader.WriteTo would convert the entire string into
// a byte slice. Custom bodies must keep incremental length and EOF checks.
func (req requestUpload) byteSource() io.WriterTo {
	if req.ContentLength <= maxInlineBody || uint64(req.ContentLength) > wire.MaxVarInt {
		return nil
	}
	switch r := memoryReader(req.Body, req.ContentLength).(type) {
	case *bytes.Buffer, *bytes.Reader:
		return r
	}
	return nil
}

// dataHead is used only after byteSource verifies the body length. The
// inline buffer reserves space for the largest DATA length varint.
func (req requestUpload) dataHead(block []byte) (*frameBuffer, []byte) {
	b, _ := prepareMessage(block, 0)
	head, _ := wire.AppendVarInt(b.data[:b.n], frameData)
	head, _ = wire.AppendVarInt(head, uint64(req.ContentLength))
	return b, head
}

// Coalesce the DATA prefix with HEADERS before the first upload write.
// prepareMessage reserves enough space for both frame headers, even for
// an eight-byte DATA length. Release scratch space before writing the body.
func (req requestUpload) writeHead(stream *transport.Stream, block []byte) (io.WriterTo, error) {
	if len(block) <= maxInlineMessage {
		if src := req.byteSource(); src != nil {
			b, buf := req.dataHead(block)
			_, err := stream.Write(buf)
			inlineFrames.Put(b)
			return src, err
		}
	}
	return nil, writeFrame(stream, frameHeaders, block)
}

// The transport already limits the packet count per admission and
// releases the stream lock between bursts. Let it choose those boundaries
// for memory-backed DATA. Only the last write may include FIN.
type uploadSink struct {
	stream    *transport.Stream
	remaining int64
	fin       bool
}

func (u *uploadSink) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	if int64(len(p)) > u.remaining {
		return 0, http.ErrContentLength
	}
	if u.fin && int64(len(p)) == u.remaining {
		n, err = u.stream.WriteFinal(p)
	} else {
		n, err = u.stream.Write(p)
	}
	u.remaining -= int64(n)
	if n != len(p) && err == nil {
		err = io.ErrShortWrite
	}
	return n, err
}

func (p *peerControlState) sendBody(stream *transport.Stream, req requestUpload, src io.WriterTo) error {
	if src != nil {
		sink := uploadSink{stream: stream, remaining: req.ContentLength, fin: len(req.Trailer) == 0}
		if _, err := src.WriteTo(&sink); err != nil {
			return err
		}
		if sink.remaining != 0 {
			return http.ErrContentLength
		}
		if sink.fin {
			return nil
		}
	} else if req.Body != nil && req.Body != http.NoBody {
		var storage []byte
		if req.ContentLength > 0 && req.ContentLength <= maxInlineBody {
			b := smallBodyBuffers.Get().(*[dataFramePrefix + maxInlineBody]byte)
			defer smallBodyBuffers.Put(b)
			storage = b[:]
		} else {
			b := requestBuffers.Get().(*[dataFramePrefix + uploadChunk]byte)
			defer requestBuffers.Put(b)
			storage = b[:]
		}
		buf := storage[dataFramePrefix:]
		var total int64
		for noProgress := 0; ; {
			n, err := req.Body.Read(buf)
			if n < 0 || n > len(buf) {
				return errors.New("http3: invalid request body read count")
			}
			if n > 0 {
				noProgress = 0
				if req.ContentLength > 0 && int64(n) > req.ContentLength-total {
					return http.ErrContentLength
				}
				total += int64(n)
				if e := writeAllHTTP3(stream, prependDataFrame(storage, n)); e != nil {
					return e
				}
			} else if err == nil {
				noProgress++
				if noProgress >= 100 {
					return io.ErrNoProgress
				}
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
		}
		if req.ContentLength > 0 && total != req.ContentLength {
			return http.ErrContentLength
		}
	}
	if err := p.writeTrailers(stream, req.Trailer); err != nil {
		return err
	}
	return stream.Close()
}
