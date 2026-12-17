package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestClientIdlePoolLRU(t *testing.T) {
	tr, first := testHTTP3(t, http.NotFound)
	_, second := testHTTP3(t, http.NotFound)
	_, third := testHTTP3(t, http.NotFound)
	tr.MaxIdleConns = 2
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	acquire := func(url string) *clientConn {
		t.Helper()
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		cc, err := tr.acquire(req)
		if err != nil {
			t.Fatal(err)
		}
		tr.release(cc)
		return cc
	}
	a, b := acquire(first), acquire(second)
	if acquire(first) != a {
		t.Fatal("connection was not reused")
	}
	c := acquire(third)
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.conns) != 2 || len(tr.pool) != 2 || tr.idle.Len() != 2 || tr.pool[a.key] != a || tr.pool[c.key] != c {
		t.Fatalf("pooled=%d, idle=%d", len(tr.pool), tr.idle.Len())
	}
	if _, ok := tr.conns[b]; ok || b.idle != nil || b.timer != nil {
		t.Fatal("least recently used entry was retained")
	}
}

func TestClientIdleTimeoutSkipsActive(t *testing.T) {
	tr, base := testHTTP3(t, http.NotFound)
	tr.IdleConnTimeout = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	tr.release(cc)
	active, err := tr.acquire(req)
	if err != nil || active != cc {
		t.Fatalf("failed to reuse: %v", err)
	}
	tr.CloseIdleConnections()
	select {
	case <-cc.peer.conn.Done():
		t.Fatal("active connection was closed")
	case <-time.After(2 * tr.IdleConnTimeout):
	}
	tr.release(active)
	select {
	case <-cc.peer.conn.Done():
	case <-ctx.Done():
		t.Fatal("connection did not expire")
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.conns) != 0 || len(tr.pool) != 0 || tr.idle.Len() != 0 {
		t.Fatal("expired entry retained")
	}
}

func TestClientDisabledIdlePooling(t *testing.T) {
	tr, base := testHTTP3(t, http.NotFound)
	tr.MaxIdleConns = -1
	tr.IdleConnTimeout = -1
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.pool) != 0 || len(tr.conns) != 0 || tr.idle.Len() != 0 {
		t.Fatal("connection was pooled")
	}
}

func TestClientTimeoutAndCancellation(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/header":
			<-r.Context().Done()
		case "/body":
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			_, _ = io.WriteString(w, "ok")
		}
	})
	tr.ResponseHeaderTimeout = 200 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/header", nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	if _, err = tr.RoundTrip(req); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("response header timeout: %v", err)
	}
	bodyCtx, stop := context.WithCancel(ctx)
	defer stop()
	req, _ = http.NewRequestWithContext(bodyCtx, "GET", base+"/body", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	result := make(chan error, 1)
	go func() { _, err := io.ReadAll(resp.Body); result <- err }()
	select {
	case err = <-result:
		t.Fatalf("header timeout incorrectly applied to body: %v", err)
	case <-time.After(tr.ResponseHeaderTimeout + 50*time.Millisecond):
	}
	stop()
	select {
	case err = <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("error after cancellation: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("response body read did not wake on cancellation")
	}
	req, _ = http.NewRequestWithContext(ctx, "GET", base+"/ok", nil)
	resp, err = tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if data, err := io.ReadAll(resp.Body); err != nil || string(data) != "ok" {
		t.Fatalf("follow-up %q: %v", data, err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.pool[cc.key] != cc || cc.users != 1 {
		t.Fatalf("shared connection or outstanding users: %d", cc.users)
	}
}

func TestClientConnectHeaderTimeout(t *testing.T) {
	tr, base := testHTTP3(t, nil, func(s *Server) {
		s.ConnectHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	})
	tr.ResponseHeaderTimeout = 100 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	src, sink := io.Pipe()
	defer sink.Close()
	req, _ := http.NewRequestWithContext(ctx, "CONNECT", base, src)
	if _, err := tr.RoundTrip(req); !errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
		t.Fatalf("CONNECT header timeout: %v", err)
	}
	if _, err := sink.Write([]byte("closed")); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("CONNECT body leaked: %v", err)
	}
}

func TestClientCanceledBeforeRequest(t *testing.T) {
	tr := NewTransport(nil, nil)
	defer tr.Close()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	body := &observedUpload{Reader: strings.NewReader("do not send")}
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://127.0.0.1/", body)
	if _, err := tr.RoundTrip(req); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if tr.pool != nil || body.reads.Load() != 0 || body.closes.Load() != 1 {
		t.Fatal("canceled request dialed or consumed request body")
	}
}

type failingUpload struct{ err error }

func (b failingUpload) Read([]byte) (int, error) { return 0, b.err }

func TestClientUploadFailureInterruptsResponse(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cause := errors.New("request body failure")
	req, _ := http.NewRequestWithContext(ctx, "POST", base, failingUpload{cause})
	if _, err := tr.RoundTrip(req); !errors.Is(err, cause) {
		t.Fatalf("upload error: %v", err)
	}
}

func TestClientTransportCloseCancelsBlockedUpload(t *testing.T) {
	started := make(chan struct{})
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) { close(started); <-r.Context().Done() })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	src, sink := io.Pipe()
	defer sink.Close()
	b := &blockingUpload{ReadCloser: src, closed: make(chan struct{})}
	req, _ := http.NewRequestWithContext(ctx, "POST", base, b)
	result := tr.asyncRequest(req)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err := tr.Close(); err != nil {
		t.Fatal(err)
	}
	if got := clientReply(t, ctx, result); got.err == nil {
		t.Fatal("unexpected response")
	}
	select {
	case <-b.closed:
	case <-ctx.Done():
		t.Fatal("transport close did not wake upload")
	}
	next, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	if _, err := tr.RoundTrip(next); err == nil {
		t.Fatal("closed transport accepted a new request")
	}
}
