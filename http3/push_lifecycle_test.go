package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
	"github.com/luzhuzai/LQUIC/internal/transport"
)

func TestPushDigestOrderAndBoundaries(t *testing.T) {
	fields := []qpack.HeaderField{{Name: "x", Value: "yz"}, {Name: "a", Value: "b"}}
	want := promiseDigest(fields)
	fields[0].NeverIndex = true
	if promiseDigest(fields) != want {
		t.Fatal("representation flags changed the digest")
	}
	fields[0].Name, fields[0].Value = "xy", "z"
	if promiseDigest(fields) == want {
		t.Fatal("undelimited field name and value")
	}
	fields[0].Name, fields[0].Value = "x", "yz"
	slices.Reverse(fields)
	if promiseDigest(fields) == want {
		t.Fatal("field order ignored")
	}
}

// Script the server's PUSH_PROMISE and unidirectional streams separately.
// Reserve an ID so that a client cancellation is valid at the server.
func writeTestPromise(w *responseWriter, id byte, fields []qpack.HeaderField) error {
	w.peer.mu.Lock()
	w.peer.push.nextID = max(w.peer.push.nextID, uint64(id)+1)
	w.peer.mu.Unlock()
	block, err := qpack.NewEncoder(io.Discard).Encode(w.stream.ID(), fields, qpack.MaxFieldSectionSize)
	if err != nil {
		return err
	}
	return w.writePushPromise(append([]byte{id}, block...))
}

func testPromiseFields(host string) []qpack.HeaderField {
	return []qpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":path", Value: "/asset"},
		{Name: ":authority", Value: host},
		{Name: "x", Value: "one"},
		{Name: "y", Value: "two"},
	}
}

func openTestPush(ctx context.Context, p *peerControlState, id byte) (*transport.Stream, error) {
	s, err := p.conn.OpenUniStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	_, err = s.Write([]byte{streamPush, id})
	return s, err
}

func awaitFinishedPush(t *testing.T, ctx context.Context, p *peerControlState, id uint64) {
	t.Helper()
	for {
		p.mu.Lock()
		entry := p.push.promises[id]
		done := entry != nil && entry.finished
		retained := done && (entry.stream != nil || entry.request != nil || entry.cancel != nil || entry.timer != nil)
		p.mu.Unlock()
		if retained {
			t.Fatal("completed push retained request, stream, context or timer")
		}
		if done {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("push %d remained active", id)
		case <-time.After(time.Millisecond):
		}
	}
}

func TestPushDuplicatePromiseAndAuthority(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	calls := make(chan string, 4)
	tr, base := testHTTP3(t, func(rw http.ResponseWriter, r *http.Request) {
		w := rw.(*responseWriter)
		fields := testPromiseFields(r.Host)
		var err error
		switch r.URL.Path {
		case "/once":
			err = writeTestPromise(w, 0, fields)
			if err == nil {
				var s *transport.Stream
				s, err = openTestPush(ctx, w.peer, 0)
				if err == nil {
					err = writeFrame(s, frameHeaders, []byte{0, 0, 0xd9})
					_ = s.Close()
				}
			}
		case "/again":
			fields[4].NeverIndex = true
			err = writeTestPromise(w, 0, fields)
		case "/no-authority":
			fields[3].Name = "host"
			if err = writeTestPromise(w, 1, fields); err != nil {
				t.Error(err)
				return
			}
			// Leave the stream open until the client rejects the promise.
			select {
			case <-r.Context().Done():
			case <-ctx.Done():
			}
			return
		case "/different":
			fields[4], fields[5] = fields[5], fields[4]
			if err = writeTestPromise(w, 0, fields); err != nil {
				t.Error(err)
			}
			return
		}
		if err != nil {
			t.Error(err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	tr.OnPush = func(req *http.Request, resp *http.Response) {
		_, _ = io.Copy(io.Discard, resp.Body)
		calls <- req.URL.Path
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	for _, path := range []string{"/once", "/again", "/no-authority", "/alive", "/different"} {
		next, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		resp, err := tr.RoundTrip(next)
		if path == "/different" {
			conn := cc.peer.conn
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-conn.Done():
			}
			var closeErr *transport.ConnectionCloseError
			if !errors.As(conn.Err(), &closeErr) || closeErr.Remote || !closeErr.Application || closeErr.Code != errGeneralProtocol {
				t.Fatalf("changed push fields: %v", conn.Err())
			}
			return
		}
		if path == "/no-authority" {
			if err == nil || !strings.Contains(err.Error(), ":authority") {
				t.Fatalf("host-only promise: %v", err)
			}
			awaitFinishedPush(t, ctx, cc.peer, 1)
			continue
		}
		if err != nil {
			t.Fatal(path, err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 204 || cc.peer.conn.Err() != nil {
			t.Fatal(path, resp.Status, err, cc.peer.conn.Err())
		}
		awaitFinishedPush(t, ctx, cc.peer, 0)
		if len(calls) != 1 {
			t.Fatalf("got %d pushes after %s", len(calls), path)
		}
	}
}

func TestPushTimeoutReleasesIdleConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tr, base := testHTTP3(t, func(rw http.ResponseWriter, r *http.Request) {
		w := rw.(*responseWriter)
		// The first promise will never receive a stream. The second receives
		// one but no response. The third stream arrives without a promise.
		for _, id := range []byte{0, 1} {
			if err := writeTestPromise(w, id, testPromiseFields(r.Host)); err != nil {
				t.Error(err)
				return
			}
		}
		for _, id := range []byte{1, 2} {
			if _, err := openTestPush(ctx, w.peer, id); err != nil {
				t.Error(err)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	tr.OnPush = func(*http.Request, *http.Response) { t.Error("incomplete push reached callback") }
	tr.ResponseHeaderTimeout = 250 * time.Millisecond
	tr.MaxIdleConns = -1
	tr.IdleConnTimeout = -1
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if !cc.peer.receivingPush() {
		t.Fatal("incomplete push was treated as idle")
	}
	tr.release(cc)
	for _, id := range []uint64{0, 1, 2} {
		awaitFinishedPush(t, ctx, cc.peer, id)
	}
	select {
	case <-ctx.Done():
		t.Fatal("expired pushes prevented idle eviction")
	case <-cc.peer.conn.Done():
	}
	if cc.peer.receivingPush() {
		t.Fatal("expired push still active")
	}
}

func TestPushCanceledBeforePromiseAndDuplicateStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	serverSide := make(chan *peerControlState, 1)
	tr, base := testHTTP3(t, func(rw http.ResponseWriter, r *http.Request) {
		w := rw.(*responseWriter)
		switch r.URL.Path {
		case "/cancel":
			serverSide <- w.peer
			if err := w.peer.sendID(frameCancelPush, 0); err != nil {
				t.Error(err)
			}
		case "/late":
			if err := writeTestPromise(w, 0, testPromiseFields(r.Host)); err != nil {
				t.Error(err)
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	tr.OnPush = func(*http.Request, *http.Response) { t.Error("canceled push reached callback") }
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	for _, path := range []string{"/cancel", "/late"} {
		next, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		resp, err := tr.RoundTrip(next)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		awaitFinishedPush(t, ctx, cc.peer, 0)
	}
	server := <-serverSide
	s, err := openTestPush(ctx, server, 0)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-s.WriteAborted():
	}
	if code, ok := s.StopCode(); !ok || code != errRequestCanceled {
		t.Fatalf("late push STOP_SENDING: code=%#x ok=%v", code, ok)
	}
	if _, err := openTestPush(ctx, server, 0); err != nil {
		t.Fatal(err)
	}
	expectRemoteH3Error(t, ctx, server.conn, errID)
}

func TestPushLocalLimitPreservesID(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var srv *Server
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		rw := w.(*responseWriter)
		opts := &http.PushOptions{Header: http.Header{"X-Test": {strings.Repeat("a", 1024)}}}
		if err := rw.Push("/too-large", opts); !errors.Is(err, qpack.ErrFieldSectionSize) {
			t.Errorf("oversized promise: %v", err)
		}
		rw.peer.mu.Lock()
		id := rw.peer.push.nextID
		rw.peer.mu.Unlock()
		if id != 0 {
			t.Errorf("push ID consumed: %d", id)
		}
		w.WriteHeader(204)
	}, func(s *Server) { srv = s })
	tr.OnPush = func(_ *http.Request, _ *http.Response) { t.Error("unexpected push") }
	cfg := DefaultQPACKConfig()
	cfg.MaxFieldSectionSize = 512
	tr.QPACK = &cfg
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	awaitH3State(t, ctx, func() bool {
		srv.mu.Lock()
		defer srv.mu.Unlock()
		for p := range srv.peers {
			p.mu.Lock()
			ok := p.push.allowed
			p.mu.Unlock()
			if ok {
				return true
			}
		}
		return false
	})
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		t.Fatal(resp.Status)
	}
}
