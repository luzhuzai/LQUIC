package http3

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"golang.org/x/net/http/httpguts"
)

// A response can complete before the upload. Keep the connection in use
// until both directions finish, including asynchronous trailer delivery.
type clientExchange struct {
	clientRequest
	uploadBody requestUpload
	cc         *clientConn
	detach     func()
	stop       func() bool
	body       atomic.Pointer[messageBody]
	closeOnce  sync.Once
	halves     atomic.Int32
	connect    bool
	aborted    atomic.Bool
}

func (x *clientExchange) completeHalf() {
	if x.halves.Add(1) == 2 {
		if x.stop != nil {
			x.stop()
		}
		if x.observer != nil {
			x.done()
		} else {
			x.cancel(nil)
		}
		x.detach()
		x.peer.clientPool.release(x.cc)
	}
}

func (x *clientExchange) closeBody() {
	x.closeOnce.Do(func() {
		if body := x.uploadBody.Body; body != nil {
			_ = body.Close()
		}
	})
}

func (x *clientExchange) responseDone(code uint64) {
	if code != 0 {
		_ = x.stream.CancelWrite(code)
		x.closeBody()
	}
	x.completeHalf()
}

// STOP_SENDING interrupts a blocked request Body.Read, but is independent
// of the response direction (RFC 9114 §4.1). In particular, do not discard
// the server's response when it chooses to stop an upload early.
func (x *clientExchange) watch(stopped <-chan struct{}) {
	for {
		select {
		case <-stopped:
			stopped = nil
			x.closeBody()
			continue
		case <-x.ctx.Done():
		case <-x.peer.conn.Done():
		}
		x.abort()
		return
	}
}

func (x *clientExchange) abort() {
	if x.halves.Load() == 2 || !x.aborted.CompareAndSwap(false, true) {
		return
	}
	_ = x.stream.CancelRead(errRequestCanceled)
	_ = x.stream.CancelWrite(errRequestCanceled)
	x.closeBody()
	if b := x.body.Load(); b != nil {
		b.finish(errRequestCanceled)
	}
}

// Only wait for the first 100, a final response, or the bounded timeout
// (RFC 9110 §10.1.1).
func (x *clientExchange) waitForContinue(allow <-chan bool, wait, timeout time.Duration) bool {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-x.ctx.Done():
		return false
	case <-x.stream.WriteAborted():
		x.startHeaderTimer(timeout)
		return false
	case proceed := <-allow:
		if !proceed {
			_ = x.stream.CancelWrite(errRequestCanceled)
		}
		return proceed
	case <-timer.C:
		return true
	}
}

func (x *clientExchange) upload(allow <-chan bool, wait, timeout time.Duration, inline []byte, src io.WriterTo) {
	if (allow != nil && !x.waitForContinue(allow, wait, timeout)) || x.Err() != nil {
		x.closeBody()
		x.completeHalf()
		return
	}
	if inline == nil {
		x.finishUpload(x.peer.sendBody(x.stream, x.uploadBody, src), timeout)
		return
	}
	b, err := prepareRequest(inline, x.uploadBody)
	if err == nil {
		var n int
		n, err = transport.TryWriteFinal(x.stream, b.data[:b.n])
		if err == nil && n < b.n {
			// Transfer the buffer to the uploader. Waiting for credit here
			// could prevent RoundTrip from reading an early response.
			go func() {
				_, e := x.stream.WriteFinal(b.data[n:b.n])
				inlineFrames.Put(b)
				x.finishUpload(e, timeout)
			}()
			return
		}
		inlineFrames.Put(b)
	}
	x.finishUpload(err, timeout)
}

func (x *clientExchange) finishUpload(err error, timeout time.Duration) {
	defer x.completeHalf()
	defer x.closeBody()
	if err != nil {
		_, stopped := x.stream.StopCode()
		if !stopped && x.Err() == nil && x.peer.conn.Err() == nil {
			x.failUpload(fmt.Errorf("http3: upload: %w", err))
		}
		_ = x.stream.CancelWrite(errRequestCanceled)
	}
	if !x.connect {
		x.startHeaderTimer(timeout)
	}
}

func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil {
		return nil, errors.New("http3: nil request")
	}
	body := req.Body
	x := &clientExchange{
		uploadBody: requestUpload{Body: body, ContentLength: req.ContentLength, Trailer: req.Trailer},
		connect:    req.Method == http.MethodConnect,
	}
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" {
		x.closeBody()
		return nil, errors.New("http3: https request URL with host is required")
	}
	_, datagrams := RequestDatagrams(req)
	cc, err := t.acquireFor(req, ConnectProtocol(req) != "" || datagrams)
	if err != nil {
		x.closeBody()
		return nil, err
	}
	peer := cc.peer
	if err = peer.checkDatagramRequest(req); err != nil {
		t.release(cc)
		x.closeBody()
		return nil, err
	}
	hasBody := body != nil && body != http.NoBody
	blocking := hasBody && memoryReader(body, req.ContentLength) == nil
	if !peer.conn.StreamTraceEnabled() && !blocking && len(req.Header.Values("Expect")) == 0 {
		x.observer = x
	}
	r := &x.clientRequest
	if err := r.open(peer, req.Context()); err != nil {
		t.release(cc)
		x.closeBody()
		return nil, err
	}
	stream := r.stream
	x.cc = cc
	x.detach = bindRequestPriority(req, peer, stream)
	if x.observer != nil {
		// A known in-memory reader cannot block in Read. Stream writes
		// already observe STOP_SENDING. Only spawn on actual cancellation.
		if ctx := x.current(); ctx.Done() != nil {
			x.stop = context.AfterFunc(ctx, x.abort)
		}
	} else {
		var stopped <-chan struct{}
		if blocking {
			stopped = stream.WriteAborted()
		}
		go x.watch(stopped)
	}

	priority := ParsePriority(req.Header.Values("Priority"))
	var headers, inline []byte
	async := hasBody && !x.connect && len(req.Header.Values("Expect")) == 0 && ConnectProtocol(req) == ""
	if priority != (Priority{Urgency: 3}) {
		err = stream.SetPriority(priority.Urgency, priority.Incremental)
	}
	if err == nil {
		headers, err = peer.encodeRequest(stream, req)
		if err == nil {
			if canInlineRequest(req, headers) {
				inline = headers
			} else if !async {
				err = writeFrame(stream, frameHeaders, headers)
			}
		}
	}
	if err != nil {
		err = r.result(err)
		_ = stream.CancelRead(errRequestCanceled)
		_ = stream.CancelWrite(errRequestCanceled)
		x.closeBody()
		x.completeHalf()
		x.completeHalf()
		return nil, err
	}

	if req.Method == http.MethodConnect {
		r.startHeaderTimer(t.ResponseHeaderTimeout)
	}
	var allow chan bool
	wait := t.ExpectContinueTimeout
	if wait == 0 {
		wait = time.Second
	}
	if wait > 0 && httpguts.HeaderValuesContainsToken(req.Header.Values("Expect"), "100-continue") {
		allow = make(chan bool, 1)
		if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.Wait100Continue != nil {
			trace.Wait100Continue()
		}
	}
	var received100 func()
	if allow != nil {
		received100 = func() { allow <- true }
	}
	if inline != nil || !hasBody && len(req.Trailer) == 0 {
		x.upload(nil, 0, t.ResponseHeaderTimeout, inline, nil)
	} else if async {
		if !x.tryMemoryUpload(headers, t.ResponseHeaderTimeout) {
			// Send headers before any potentially blocking read of the body.
			go func() {
				src, e := x.uploadBody.writeHead(stream, headers)
				x.afterUploadHead(src, e, t.ResponseHeaderTimeout)
			}()
		}
	} else {
		go x.upload(allow, wait, t.ResponseHeaderTimeout, nil, nil)
	}
	resp, err := peer.readResponse(stream, req, received100)
	if allow != nil {
		close(allow)
	}
	if err = r.result(err); err != nil {
		_ = stream.CancelRead(errRequestCanceled)
		_ = stream.CancelWrite(errRequestCanceled)
		peer.abandon(stream)
		x.closeBody()
		x.completeHalf()
		return nil, err
	}
	if resp.StatusCode == http.StatusMisdirectedRequest {
		t.misdirected(cc, req.URL.Host)
	}
	b := resp.Body.(*messageBody)
	b.clientContext = req.Context()
	b.onFinish = x.responseDone
	x.body.Store(b)
	// If cancellation won before publication, the callback may have
	// already returned. Otherwise it sees b. finish is idempotent.
	if x.Err() != nil || peer.closed() {
		b.finish(errRequestCanceled)
	}
	return resp, nil
}

func (x *clientExchange) afterUploadHead(src io.WriterTo, err error, timeout time.Duration) {
	if err != nil {
		x.failUpload(err)
		_ = x.stream.CancelRead(errRequestCanceled)
		_ = x.stream.CancelWrite(errRequestCanceled)
		x.closeBody()
		x.completeHalf()
		return
	}
	x.upload(nil, 0, timeout, nil, src)
}

var errContinueUpload = errors.New("http3: resume upload asynchronously")

type tryUploadSink struct {
	stream *transport.Stream
	size   int64
}

func (s tryUploadSink) Write(p []byte) (int, error) {
	// The source must present all remaining bytes at once before this
	// path may attach FIN. Otherwise resume with the ordinary upload sink.
	if int64(len(p)) != s.size {
		return 0, errContinueUpload
	}
	// At most two bounded reservations. A short write never publishes FIN.
	total := 0
	for range 2 {
		n, err := transport.TryWriteFinal(s.stream, p[total:])
		total += n
		if err != nil || total == len(p) {
			return total, err
		}
		if n == 0 {
			break
		}
	}
	return total, errContinueUpload
}

// Only the exact bytes.Reader and bytes.Buffer wrappers advance their
// cursor on a partial WriteTo, allowing safe handoff without copying.
// Keep streaming sources, trailers and user callbacks off this goroutine.
func (x *clientExchange) tryMemoryUpload(block []byte, timeout time.Duration) bool {
	if x.observer == nil || len(block) > maxInlineMessage || len(x.uploadBody.Trailer) != 0 {
		return false
	}
	src := x.uploadBody.byteSource()
	if src == nil {
		return false
	}
	b, head := x.uploadBody.dataHead(block)
	n, err := transport.TryWritePrefix(x.stream, head)
	if err == nil && n < len(head) {
		go func() {
			_, e := x.stream.Write(head[n:])
			inlineFrames.Put(b)
			x.afterUploadHead(src, e, timeout)
		}()
		return true
	}
	inlineFrames.Put(b)
	if err != nil {
		x.afterUploadHead(src, err, timeout)
		return true
	}
	written, err := src.WriteTo(tryUploadSink{x.stream, x.uploadBody.ContentLength})
	if err == errContinueUpload {
		x.uploadBody.ContentLength -= written
		go x.upload(nil, 0, timeout, nil, src)
		return true
	}
	if err == nil && written != x.uploadBody.ContentLength {
		err = http.ErrContentLength
	}
	x.finishUpload(err, timeout)
	return true
}
