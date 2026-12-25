package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"
)

// An application may never read a response after canceling its request.
// Release the connection even when cancellation follows the final headers.
func TestClientCancellationReleasesUnreadResponse(t *testing.T) {
	f := clientFixtureFor(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	if err := writeFrame(st, frameHeaders, []byte{0, 0, 0xd9}); err != nil {
		t.Fatal(err)
	}
	r := clientReply(t, f.ctx, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	cancel()
	select {
	case <-st.WriteAborted():
	case <-f.ctx.Done():
		t.Fatal("unread response not canceled")
	}
	for {
		f.tr.mu.Lock()
		users := -1
		for cc := range f.tr.conns {
			users = cc.users
		}
		f.tr.mu.Unlock()
		if users == 0 {
			break
		}
		select {
		case <-time.After(time.Millisecond):
		case <-f.ctx.Done():
			t.Fatalf("canceled exchange still holds the connection, users=%d", users)
		}
	}
	if err := r.resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if r.resp.Body.(*messageBody).onFinish != nil {
		t.Fatal("closed body retained the exchange")
	}
}

// Neither the single-frame upload nor a blocked stream write requires
// subscribing to STOP_SENDING on behalf of an in-memory reader.
func TestClientStopSendingDuringMemoryUpload(t *testing.T) {
	f := clientFixtureFor(t)
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodPost, f.url, bytes.NewReader(make([]byte, 512<<10)))
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	if err := st.CancelRead(errNoError); err != nil {
		t.Fatal(err)
	}
	clientSendOK(t, st)
	r := clientReply(t, f.ctx, result)
	if r.err != nil || r.resp.StatusCode != http.StatusOK {
		t.Fatalf("early response %v, %v", r.resp, r.err)
	}
	if _, err := io.ReadAll(r.resp.Body); err != nil {
		t.Fatal(err)
	}
	if r.resp.Body.(*messageBody).onFinish != nil {
		t.Fatal("body retained the exchange after EOF")
	}
}

// Closing a connection must retire even an unread response with no parent
// cancellation signal. In particular, waiting for a future Read is insufficient.
func TestClientConnectionCloseReleasesUnreadResponse(t *testing.T) {
	f := clientFixtureFor(t)
	req, _ := http.NewRequest(http.MethodGet, f.url, nil)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	f.settings(t, conn)
	if err := writeFrame(st, frameHeaders, []byte{0, 0, 0xd9}); err != nil {
		t.Fatal(err)
	}
	r := clientReply(t, f.ctx, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	cc := f.tr.pooledConnection(req.URL.Host)
	if cc == nil {
		t.Fatal("no pooled connection")
	}
	if err := conn.CloseWithError(errNoError, ""); err != nil {
		t.Fatal(err)
	}
	tick := time.NewTicker(time.Millisecond)
	defer tick.Stop()
	for {
		f.tr.mu.Lock()
		users := cc.users
		f.tr.mu.Unlock()
		if users == 0 {
			break
		}
		select {
		case <-tick.C:
		case <-f.ctx.Done():
			t.Fatalf("unread response still holds %d connection users", users)
		}
	}
	if r.resp.Body.(*messageBody).onFinish != nil {
		t.Fatal("unread response retained exchange after disconnect")
	}
}

// A later GOAWAY must leave a delivered response open, even when the
// cutoff names its stream.
func TestClientGoAwayAfterFinalHeaders(t *testing.T) {
	f := clientFixtureFor(t)
	req, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.url, nil)
	result := f.tr.asyncRequest(req)
	conn, st := f.accept(t)
	control := f.settings(t, conn)
	if err := writeFrame(st, frameHeaders, []byte{0, 0, 0xd9}); err != nil {
		t.Fatal(err)
	}
	r := clientReply(t, f.ctx, result)
	if r.err != nil {
		t.Fatal(r.err)
	}
	cc := f.tr.pooledConnection(req.URL.Host)
	if cc == nil {
		t.Fatal("no pooled connection")
	}
	if err := writeFrame(control, frameGoAway, []byte{0}); err != nil {
		t.Fatal(err)
	}
	for !cc.peer.draining() {
		select {
		case <-time.After(time.Millisecond):
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		}
	}
	if err := writeFrame(st, frameData, []byte("late")); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(r.resp.Body); err != nil || string(data) != "late" {
		t.Fatalf("response after GOAWAY: %q, %v", data, err)
	}
}

func TestClientCancellationDuringStreamAdmission(t *testing.T) {
	f := clientFixtureFor(t)
	first, _ := http.NewRequestWithContext(f.ctx, http.MethodGet, f.url, nil)
	initial := f.tr.asyncRequest(first)
	conn, st := f.accept(t)
	f.settings(t, conn)
	ctx, cancel := context.WithCancelCause(f.ctx)
	defer cancel(nil)
	pending := f.tr.asyncRequest(first.Clone(ctx))
	f.waitRequests(t, 2)
	cause := errors.New("caller canceled credit wait")
	cancel(cause)
	if r := clientReply(t, f.ctx, pending); !errors.Is(r.err, cause) {
		t.Fatalf("credit waiter returned %v", r.err)
	}
	clientSendOK(t, st)
	if r := clientReply(t, f.ctx, initial); r.err != nil || r.resp.StatusCode != http.StatusOK {
		t.Fatalf("accepted request affected by cancellation: %v", r.err)
	}
}
