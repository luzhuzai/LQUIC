package http3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/server"
)

type clientResult struct {
	resp *http.Response
	err  error
}

func (tr *Transport) asyncRequest(req *http.Request) <-chan clientResult {
	result := make(chan clientResult, 1)
	go func() {
		resp, err := tr.RoundTrip(req)
		result <- clientResult{resp, err}
	}()
	return result
}

func clientReply(t *testing.T, ctx context.Context, done <-chan clientResult) clientResult {
	t.Helper()
	select {
	case result := <-done:
		if result.resp != nil {
			t.Cleanup(func() { _ = result.resp.Body.Close() })
		}
		return result
	case <-ctx.Done():
		t.Fatal("waiting for response", ctx.Err())
		return clientResult{}
	}
}

// The raw server controls the ordering of SETTINGS, GOAWAY, responses,
// resets and stream credit independently of the HTTP/3 server implementation.
type clientFixture struct {
	ctx    context.Context
	tr     *Transport
	url    string
	server *server.Server
}

func clientFixtureFor(t *testing.T) clientFixture {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	cfg := ConfigureTLSConfig(ts.TLS)
	ts.Close()
	ep, err := server.New(server.Config{
		Addr: "127.0.0.1:0", TLSConfig: cfg,
		QUICConfig: &lquic.QUICConfig{InitialMaxStreamsBidi: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	tr := NewTransport(&tls.Config{RootCAs: roots}, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	t.Cleanup(func() { cancel(); _ = tr.Close(); _ = ep.Close() })
	return clientFixture{ctx, tr, "https://" + ep.Addr().String(), ep}
}

func (f clientFixture) accept(t *testing.T) (*lquic.Conn, *lquic.Stream) {
	t.Helper()
	conn, err := f.server.Accept(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = lquic.AwaitHandshake(f.ctx, conn); err != nil {
		t.Fatal(err)
	}
	st, err := conn.AcceptStream(f.ctx)
	if err != nil {
		t.Fatal("waiting for first request before SETTINGS:", err)
	}
	stop := context.AfterFunc(f.ctx, func() { _ = st.CancelRead(errRequestCanceled) })
	defer stop()
	if typ, err := readVarint(st); err != nil || typ != frameHeaders {
		t.Fatalf("request HEADERS %d, %v", typ, err)
	}
	size, err := readVarint(st)
	if err != nil || size < 2 {
		t.Fatalf("request field section size %d, %v", size, err)
	}
	block := make([]byte, int(size))
	if _, err = io.ReadFull(st, block); err != nil || block[0] != 0 {
		t.Fatalf("first request used a dynamic reference before SETTINGS: %x, %v", block, err)
	}
	return conn, st
}

func (f clientFixture) settings(t *testing.T, conn *lquic.Conn) *lquic.Stream {
	t.Helper()
	control, err := conn.OpenUniStreamSync(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = control.Write([]byte{streamControl, frameSettings, 0}); err != nil {
		t.Fatal(err)
	}
	return control
}

func clientSendOK(t *testing.T, st *lquic.Stream) {
	t.Helper()
	if err := writeFrame(st, frameHeaders, []byte{0, 0, 0xd9}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func (f clientFixture) waitRequests(t *testing.T, count int) *peerControlState {
	t.Helper()
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		f.tr.mu.Lock()
		var p *peerControlState
		for cc := range f.tr.conns {
			p = cc.peer
			break
		}
		f.tr.mu.Unlock()
		if p != nil {
			p.mu.Lock()
			n := len(p.requests)
			p.mu.Unlock()
			if count == n {
				return p
			}
		}
		select {
		case <-tick.C:
		case <-f.ctx.Done():
			t.Fatalf("waiting for %d requests", count)
		}
	}
}

func TestClientGoAwayDuringStreamAdmission(t *testing.T) {
	f := clientFixtureFor(t)
	first, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.url, nil)
	initial := f.tr.asyncRequest(first)
	conn, st := f.accept(t)
	control := f.settings(t, conn)
	second, _ := http.NewRequestWithContext(f.ctx, http.MethodPost, f.url, strings.NewReader("pending"))
	pending := f.tr.asyncRequest(second)
	p := f.waitRequests(t, 2)
	// All existing requests are still accepted. A credit waiter must stop
	// even though its prospective ID is below the advertised maximum.
	maxID, _ := appendHTTP3Varint(nil, (1<<62)-4)
	if err := writeFrame(control, frameGoAway, maxID); err != nil {
		t.Fatal(err)
	}
	if r := clientReply(t, f.ctx, pending); !errors.Is(r.err, ErrRequestRejected) {
		t.Fatalf("credit waiter: %v", r.err)
	}
	if _, err := p.openRequest(f.ctx); !errors.Is(err, ErrRequestRejected) {
		t.Fatalf("draining connection admitted a request: %v", err)
	}
	if err := writeFrame(control, frameGoAway, []byte{0}); err != nil {
		t.Fatal(err)
	}
	if r := clientReply(t, f.ctx, initial); !errors.Is(r.err, ErrRequestRejected) {
		t.Fatalf("second GOAWAY: %v", r.err)
	}
	select {
	case <-st.WriteAborted():
	case <-f.ctx.Done():
		t.Fatal("rejected stream was not canceled")
	}
	f.waitRequests(t, 0)
}

func TestClientGoAwayKeepsAcceptedRequest(t *testing.T) {
	f := clientFixtureFor(t)
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.url, nil)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	control := f.settings(t, conn)
	if err := writeFrame(control, frameGoAway, []byte{4}); err != nil {
		t.Fatal(err)
	}
	p := f.waitRequests(t, 1)
	for !p.draining() {
		select {
		case <-time.After(time.Millisecond):
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		}
	}
	clientSendOK(t, st)
	if r := clientReply(t, f.ctx, result); r.err != nil || r.resp.StatusCode != 200 {
		t.Fatal(r.err)
	}
	next := f.tr.asyncRequest(req.Clone(f.ctx))
	nextConn, st := f.accept(t)
	if conn == nextConn {
		t.Fatal("reused draining connection")
	}
	f.settings(t, nextConn)
	clientSendOK(t, st)
	if r := clientReply(t, f.ctx, next); r.err != nil || r.resp.StatusCode != 200 {
		t.Fatal(r.err)
	}
}

func TestClientRetrySignal(t *testing.T) {
	for _, tc := range []struct {
		name  string
		code  uint64
		retry bool
	}{
		{"rejected", errRequestRejected, true},
		{"canceled", errRequestCanceled, false},
		{"connection closed", 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := clientFixtureFor(t)
			req, _ := http.NewRequestWithContext(f.ctx, "POST", f.url, strings.NewReader("non-idempotent"))
			result := f.tr.asyncRequest(req)
			conn, st := f.accept(t)
			f.settings(t, conn)
			var err error
			if tc.code == 0 {
				err = conn.CloseWithError(errNoError, "")
			} else {
				err = st.CancelWrite(tc.code)
			}
			if err != nil {
				t.Fatal(err)
			}
			got := clientReply(t, f.ctx, result)
			if got.err == nil || errors.Is(got.err, ErrRequestRejected) != tc.retry {
				t.Fatalf("unexpected retry indication %v", got.err)
			}
		})
	}
}

func TestClientResponseBeforeUploadCompletion(t *testing.T) {
	f := clientFixtureFor(t)
	src, sink := io.Pipe()
	defer sink.Close()
	req, _ := http.NewRequestWithContext(f.ctx, "POST", f.url, src)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	clientSendOK(t, st)
	r := clientReply(t, f.ctx, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if _, err := io.ReadAll(r.resp.Body); err != nil {
		t.Fatal(err)
	}
	f.tr.CloseIdleConnections()
	f.tr.mu.Lock()
	active := len(f.tr.conns)
	f.tr.mu.Unlock()
	if active != 1 {
		t.Fatal("uploading request was considered idle")
	}
	if _, err := io.WriteString(sink, "late"); err != nil {
		t.Fatal(err)
	}
	_ = sink.Close()
	stop := context.AfterFunc(f.ctx, func() { _ = st.CancelRead(errRequestCanceled) })
	defer stop()
	if data, err := io.ReadAll(st); err != nil || string(data) != "\x00\x04late" {
		t.Fatalf("request after early response: %q, %v", data, err)
	}
}

type blockingUpload struct {
	io.ReadCloser
	closed chan struct{}
}

func (b *blockingUpload) Close() error {
	close(b.closed)
	return b.ReadCloser.Close()
}

func TestClientStopSendingPreservesResponse(t *testing.T) {
	f := clientFixtureFor(t)
	src, sink := io.Pipe()
	defer sink.Close()
	body := &blockingUpload{ReadCloser: src, closed: make(chan struct{})}
	req, _ := http.NewRequestWithContext(f.ctx, "POST", f.url, body)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	if err := st.CancelRead(errNoError); err != nil {
		t.Fatal(err)
	}
	select {
	case <-body.closed:
	case <-f.ctx.Done():
		t.Fatal("blocked request body still open after STOP_SENDING")
	}
	clientSendOK(t, st)
	if r := clientReply(t, f.ctx, result); r.err != nil || r.resp.StatusCode != 200 {
		t.Fatal(r.err)
	}
}

type observedUpload struct {
	io.Reader
	reads, closes atomic.Int32
}

func (b *observedUpload) Read(dst []byte) (int, error) { b.reads.Add(1); return b.Reader.Read(dst) }
func (b *observedUpload) Close() error                 { b.closes.Add(1); return nil }

func TestClientContinuePreventsRejectedUpload(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusForbidden) })
	ctx, stop := context.WithTimeout(t.Context(), 4*time.Second)
	defer stop()
	var wait atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Wait100Continue: func() { wait.Store(true) }})
	body := &observedUpload{Reader: strings.NewReader("never upload")}
	req, _ := http.NewRequestWithContext(ctx, "POST", base, body)
	req.Header.Set("Expect", "100-continue")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err = io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
	for body.closes.Load() == 0 {
		select {
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if !wait.Load() || body.reads.Load() != 0 || body.closes.Load() != 1 || resp.StatusCode != 403 {
		t.Fatalf("waiting=%v, reads=%d, closes=%d, status=%d", wait.Load(), body.reads.Load(), body.closes.Load(), resp.StatusCode)
	}
}
