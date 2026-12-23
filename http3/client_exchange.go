package http3

import (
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
	*clientRequest
	uploadBody requestUpload
	release    func()
	body       atomic.Pointer[messageBody]
	closeOnce  sync.Once
	halves     atomic.Int32
	connect    bool
}

func (x *clientExchange) completeHalf() {
	if x.halves.Add(1) == 2 {
		// result already retired the request from GOAWAY tracking. Both
		// halves are now done, so cancel also wakes a pending watcher.
		x.cancel(nil)
		x.release()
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
		if x.halves.Load() == 2 {
			return
		}
		_ = x.stream.CancelRead(errRequestCanceled)
		_ = x.stream.CancelWrite(errRequestCanceled)
		x.closeBody()
		if b := x.body.Load(); b != nil {
			b.finish(errRequestCanceled)
		}
		return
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
	if (allow != nil && !x.waitForContinue(allow, wait, timeout)) || x.ctx.Err() != nil {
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
		if !stopped && x.ctx.Err() == nil && x.peer.conn.Err() == nil {
			x.cancel(fmt.Errorf("http3: upload: %w", err))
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
	r, err := peer.openRequest(req.Context())
	if err != nil {
		t.release(cc)
		x.closeBody()
		return nil, err
	}
	stream := r.stream
	detach := bindRequestPriority(req, peer, stream)
	x.clientRequest = r
	x.release = func() { detach(); t.release(cc) }
	// A known in-memory reader cannot block in Read. STOP_SENDING
	// interrupts its stream writes without an extra subscription.
	hasBody := body != nil && body != http.NoBody
	var stopped <-chan struct{}
	if hasBody && memoryReader(body, req.ContentLength) == nil {
		stopped = stream.WriteAborted()
	}
	go x.watch(stopped)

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
		// Send headers before any potentially blocking read of the body.
		go func() {
			src, e := x.uploadBody.writeHead(stream, headers)
			if e != nil {
				x.cancel(e)
				_ = stream.CancelRead(errRequestCanceled)
				_ = stream.CancelWrite(errRequestCanceled)
				x.closeBody()
				x.completeHalf()
				return
			}
			x.upload(nil, 0, t.ResponseHeaderTimeout, nil, src)
		}()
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
	// If the watcher exited before publication, its cancellation is
	// already observable. Otherwise it will see b. finish is idempotent.
	if x.ctx.Err() != nil || peer.closed() {
		b.finish(errRequestCanceled)
	}
	return resp, nil
}
