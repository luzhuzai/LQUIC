package http3

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"testing"
)

func TestClientShutdownGoAway(t *testing.T) {
	f := clientFixtureFor(t)
	req, _ := http.NewRequestWithContext(f.ctx, "GET", f.url, nil)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	control, err := conn.AcceptUniStream(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	stop := context.AfterFunc(f.ctx, func() { _ = control.CancelRead(errRequestCanceled) })
	defer stop()
	if typ, err := readVarint(control); err != nil || typ != streamControl {
		t.Fatal("missing control stream")
	}
	if _, err := readSettings(control); err != nil {
		t.Fatal(err)
	}
	expired, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := f.tr.Shutdown(expired); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown returned %v", err)
	}
	if _, err := f.tr.RoundTrip(req.Clone(f.ctx)); err == nil {
		t.Fatal("new request admitted during shutdown")
	}
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- f.tr.Shutdown(f.ctx) }()
	}
	if typ, err := readVarint(control); err != nil || typ != frameGoAway {
		t.Fatalf("GOAWAY type %d, %v", typ, err)
	}
	if n, err := readVarint(control); err != nil || n != 8 {
		t.Fatalf("GOAWAY size %d, %v", n, err)
	}
	if id, err := readVarint(control); err != nil || id != (1<<62)-1 {
		t.Fatalf("push cutoff %d, %v", id, err)
	}
	clientSendOK(t, st)
	resp := clientReply(t, f.ctx, result)
	if resp.err != nil {
		t.Fatal(resp.err)
	}
	select {
	case err := <-done:
		t.Fatalf("response still in use, shutdown returned %v", err)
	default:
	}
	if _, err = io.ReadAll(resp.resp.Body); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = <-done; err != nil {
			t.Fatal(err)
		}
	}
}

func TestClientShutdownPendingDialInterruptedByClose(t *testing.T) {
	// Block certificate verification until admission has stopped. Close must
	// remain independent of the application callback and unblock Shutdown.
	f := clientFixtureFor(t)
	blocked, release := make(chan struct{}), make(chan struct{})
	f.tr.TLSClientConfig.VerifyConnection = func(_ tls.ConnectionState) error {
		close(blocked)
		select {
		case <-release:
		case <-f.ctx.Done():
			return f.ctx.Err()
		}
		return nil
	}
	req, _ := http.NewRequestWithContext(f.ctx, "GET", f.url, nil)
	result := f.tr.asyncRequest(req)
	select {
	case <-blocked:
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	expired, cancel := context.WithCancel(f.ctx)
	cancel()
	if err := f.tr.Shutdown(expired); !errors.Is(err, context.Canceled) {
		t.Fatalf("shutdown lost pending dial: %v", err)
	}
	if err := f.tr.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.tr.Shutdown(f.ctx); err != nil {
		t.Fatal(err)
	}
	if r := clientReply(t, f.ctx, result); r.err == nil {
		t.Fatal("request succeeded after Close")
	}
	close(release)
}
