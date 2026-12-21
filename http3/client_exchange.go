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
	connect    bool
	closeBody  func()
	release    func()
	halves     atomic.Int32

	headerDone chan struct{}
	body       *messageBody // published by closing headerDone
	finished   chan struct{}
}

func (x *clientExchange) completeHalf() {
	if x.halves.Add(1) == 2 {
		close(x.finished)
		x.done()
		x.release()
	}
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
func (x *clientExchange) watch() {
	stopped := x.stream.WriteAborted()
	for {
		select {
		case <-x.finished:
			return
		case <-stopped:
			stopped = nil
			x.closeBody()
			continue
		case <-x.ctx.Done():
			select {
			case <-x.finished:
				return
			default:
			}
		case <-x.peer.conn.Done():
		}
		_ = x.stream.CancelRead(errRequestCanceled)
		_ = x.stream.CancelWrite(errRequestCanceled)
		x.closeBody()
		<-x.headerDone
		if x.body != nil {
			x.body.finish(errRequestCanceled)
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
	closeBody := sync.OnceFunc(func() {
		if body != nil {
			_ = body.Close()
		}
	})
	if req.URL == nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" {
		closeBody()
		return nil, errors.New("http3: https request URL with host is required")
	}
	_, datagrams := RequestDatagrams(req)
	cc, err := t.acquireFor(req, ConnectProtocol(req) != "" || datagrams)
	if err != nil {
		closeBody()
		return nil, err
	}
	peer := cc.peer
	if err = peer.checkDatagramRequest(req); err != nil {
		t.release(cc)
		closeBody()
		return nil, err
	}
	r, err := peer.openRequest(req.Context())
	if err != nil {
		t.release(cc)
		closeBody()
		return nil, err
	}
	stream := r.stream
	detach := bindRequestPriority(req, peer, stream)
	x := &clientExchange{
		clientRequest: r,
		uploadBody:    requestUpload{Body: req.Body, ContentLength: req.ContentLength, Trailer: req.Trailer},
		connect:       req.Method == http.MethodConnect,
		closeBody:     closeBody,
		release:       func() { detach(); t.release(cc) },
		headerDone:    make(chan struct{}),
		finished:      make(chan struct{}),
	}
	defer close(x.headerDone)
	go x.watch()

	priority := ParsePriority(req.Header.Values("Priority"))
	var headers, inline []byte
	hasBody := body != nil && body != http.NoBody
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
		closeBody()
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
		closeBody()
		x.completeHalf()
		return nil, err
	}
	if resp.StatusCode == http.StatusMisdirectedRequest {
		t.misdirected(cc, req.URL.Host)
	}
	x.body = resp.Body.(*messageBody)
	x.body.clientContext = req.Context()
	x.body.onFinish = x.responseDone
	return resp, nil
}
