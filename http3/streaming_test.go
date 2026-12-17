package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/server"
)

func testHTTP3(t *testing.T, h http.HandlerFunc, configure ...func(*Server)) (*Transport, string) {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	config := ConfigureTLSConfig(ts.TLS)
	ts.Close()
	s := NewServer(h, config, nil)
	for _, fn := range configure {
		fn(s)
	}
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: config, QUICConfig: s.QUICConfig})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ep) }()
	tr := NewTransport(&tls.Config{InsecureSkipVerify: true}, nil)
	t.Cleanup(func() { _ = tr.Close(); _ = ep.Close(); <-done })
	return tr, "https://" + ep.Addr().String()
}

func TestStreamingDuplexAndTrailers(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		first := make([]byte, 3)
		if _, err := io.ReadFull(r.Body, first); err != nil || string(first) != "abc" {
			t.Errorf("prefix=%q %v", first, err)
			return
		}
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Trailer", "X-Sum")
		if _, err := io.WriteString(w, "ready"); err != nil {
			t.Error(err)
			return
		}
		w.(http.Flusher).Flush()
		rest, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
			return
		}
		if got := r.Trailer.Get("X-Upload"); got != "done" {
			t.Errorf("request trailer=%q", got)
		}
		if _, err = w.Write(rest); err != nil {
			t.Error(err)
			return
		}
		w.Header().Set("X-Sum", fmt.Sprint(len(rest)))
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	hint := make(chan int, 1)
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{Got1xxResponse: func(code int, _ textproto.MIMEHeader) error { hint <- code; return nil }})
	reader, writer := io.Pipe()
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, base+"/duplex", reader)
	req.Trailer = http.Header{"X-Upload": {"done"}}
	feedback := make(chan struct{})
	payload := bytes.Repeat([]byte("abcdefgh"), 1024)
	go func() {
		defer writer.Close()
		if _, err := writer.Write([]byte("abc")); err != nil {
			return
		}
		select {
		case <-feedback:
			_, _ = writer.Write(payload)
		case <-ctx.Done():
		}
	}()
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	select {
	case code := <-hint:
		if code != 103 {
			t.Fatalf("unexpected hint %d", code)
		}
	default:
		t.Fatal("missing 103")
	}
	b := make([]byte, 5)
	if _, err = io.ReadFull(resp.Body, b); err != nil || string(b) != "ready" {
		t.Fatalf("prefix=%q %v", b, err)
	}
	close(feedback)
	body, err := io.ReadAll(resp.Body)
	if err != nil || !bytes.Equal(body, payload) {
		t.Fatalf("streamed %d/%d, %v", len(body), len(payload), err)
	}
	if got := resp.Trailer.Get("X-Sum"); got != fmt.Sprint(len(payload)) {
		t.Fatalf("response trailer=%q", got)
	}
}

func TestPooledConcurrentRequests(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Echo", r.Header.Get("X-Example"))
		_, _ = io.WriteString(w, r.URL.Path)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var group sync.WaitGroup
	for i := range 10 {
		group.Add(1)
		go func() {
			defer group.Done()
			path := fmt.Sprintf("/%d", i)
			req, _ := http.NewRequestWithContext(ctx, "GET", base+path, nil)
			req.Header.Set("X-Example", strings.Repeat("abc", 512))
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil || string(got) != path || resp.Header.Get("X-Echo") != req.Header.Get("X-Example") {
				t.Errorf("%s body=%q, %v, echo=%d", path, got, err, len(resp.Header.Get("X-Echo")))
			}
		}()
	}
	group.Wait()
	tr.mu.Lock()
	if len(tr.conns) != 1 {
		t.Errorf("pooled connections=%d", len(tr.conns))
	}
	for cc := range tr.conns {
		if cc.users != 0 {
			t.Errorf("users=%d", cc.users)
		}
	}
	tr.mu.Unlock()
	tr.CloseIdleConnections()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.pool) != 0 || len(tr.conns) != 0 {
		t.Fatal("idle connections retained")
	}
}

func TestHTTP3ServerPush(t *testing.T) {
	accepted := make(chan string, 1)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/index" {
			if err := w.(http.Pusher).Push("/script.js", nil); err != nil {
				t.Error(err)
			}
			_, _ = io.WriteString(w, "index")
		} else {
			_, _ = io.WriteString(w, "push")
		}
	})
	tr.OnPush = func(req *http.Request, resp *http.Response) {
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Error(err)
		}
		accepted <- req.URL.Path + " " + string(data)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	for _, path := range []string{"/warmup", "/index"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
	}
	select {
	case got := <-accepted:
		if got != "/script.js push" {
			t.Fatalf("push=%q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestQPACKSettings(t *testing.T) {
	var raw bytes.Buffer
	if err := writeFrame(&raw, frameSettings, wtSettings(nil, true)); err != nil {
		t.Fatal(err)
	}
	s, err := readSettings(&raw)
	if err != nil || s[settingQPACKMaxTableCapacity] != qpack.MaxTableCapacity || s[settingQPACKBlockedStreams] != qpack.MaxBlockedStreams {
		t.Fatalf("settings=%v, %v", s, err)
	}
	for _, payload := range [][]byte{{1, 2, 1, 3}, {7, 0, 7, 0}, {2, 0}, {3, 0}, {4, 0}, {5, 0}} {
		raw.Reset()
		if err := writeFrame(&raw, frameSettings, payload); err != nil {
			t.Fatal(err)
		}
		if _, err = readSettings(&raw); err == nil {
			t.Errorf("invalid SETTINGS accepted: %x", payload)
		}
	}
}

func TestGracefulShutdown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	config := ConfigureTLSConfig(ts.TLS)
	ts.Close()
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: config})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	release := make(chan struct{})
	started := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
			return
		}
		_, _ = io.WriteString(w, "delivered")
	})
	s := NewServer(h, config, nil)
	done := make(chan error, 1)
	go func() { done <- s.Serve(ep) }()
	tr := NewTransport(&tls.Config{InsecureSkipVerify: true}, nil)
	defer tr.Close()
	result := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ep.Addr().String()+"/", nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			defer resp.Body.Close()
			data, readErr := io.ReadAll(resp.Body)
			if readErr != nil || string(data) != "delivered" {
				err = fmt.Errorf("response %q %v", data, readErr)
			}
		}
		result <- err
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	closed := make(chan error, 1)
	go func() { closed <- s.Shutdown(ctx) }()
	if err = <-done; err != http.ErrServerClosed {
		t.Fatalf("Serve = %v", err)
	}
	tr.mu.Lock()
	var p *peerControlState
	for cc := range tr.conns {
		p = cc.peer
	}
	tr.mu.Unlock()
	if p == nil {
		t.Fatal("missing active connection")
	}
	for !p.draining() {
		select {
		case err := <-closed:
			t.Fatalf("shutdown completed before active request: %v", err)
		case <-time.After(time.Millisecond):
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if p.rejected(0) || !p.rejected(4) {
		t.Fatal("wrong GOAWAY cutoff")
	}
	close(release)
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if err = <-closed; err != nil {
		t.Fatal(err)
	}
}

func TestCancelRequestKeepsConnection(t *testing.T) {
	started, canceled := make(chan struct{}), make(chan struct{})
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wait" {
			close(started)
			<-r.Context().Done()
			close(canceled)
			return
		}
		_, _ = io.WriteString(w, "ok")
	})
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	first, _ := http.NewRequestWithContext(reqCtx, "GET", base+"/wait", nil)
	result := make(chan error, 1)
	go func() { _, err := tr.RoundTrip(first); result <- err }()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	tr.mu.Lock()
	var peer *clientConn
	for cc := range tr.conns {
		peer = cc
	}
	tr.mu.Unlock()
	cancel()
	if err := <-result; err != context.Canceled {
		t.Fatalf("request cancellation = %v", err)
	}
	select {
	case <-canceled:
	case <-ctx.Done():
		t.Fatal("handler did not receive cancellation")
	}
	second, _ := http.NewRequestWithContext(ctx, "GET", base+"/ok", nil)
	resp, err := tr.RoundTrip(second)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil || string(data) != "ok" {
		t.Fatalf("follow-up = %s, %v", data, err)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if _, kept := tr.conns[peer]; !kept || len(tr.conns) != 1 {
		t.Error("cancellation closed a shared connection")
	}
}
