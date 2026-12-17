package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/server"
	"github.com/luzhuzai/LQUIC/webtransport"
)

func testWebTransport(t *testing.T, limits *WebTransportLimits) (*Transport, string, <-chan *webtransport.Session) {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	config := ConfigureTLSConfig(ts.TLS)
	ts.Close()
	q := &lquic.QUICConfig{EnableDatagrams: true, EnableReliableStreamReset: true}
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: config, QUICConfig: q})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	sessions := make(chan *webtransport.Session, 4)
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, ok := webtransport.SessionFromContext(r.Context())
		if !ok {
			http.Error(w, "missing session", 500)
			return
		}
		if r.Header.Get("WT-Available-Protocols") != "" {
			w.Header().Set("WT-Protocol", `"example"`)
		}
		w.WriteHeader(http.StatusCreated)
		sessions <- session
		select {
		case <-session.Done():
		case <-r.Context().Done():
		}
	})
	s := NewServer(h, config, q)
	s.WebTransportLimits = limits
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ep) }()
	tr := NewTransport(&tls.Config{InsecureSkipVerify: true}, &lquic.QUICConfig{EnableDatagrams: true})
	tr.WebTransportLimits = limits
	t.Cleanup(func() { _ = tr.Close(); _ = ep.Close(); <-done })
	return tr, "https://" + ep.Addr().String(), sessions
}

func dialWT(t *testing.T, ctx context.Context, tr *Transport, base string, sessions <-chan *webtransport.Session) (*webtransport.Session, *webtransport.Session) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodConnect, base+"/wt", nil)
	req.Header.Set("Origin", base)
	req.Header.Set("WT-Available-Protocols", `"unused", "example"`)
	c, resp, err := tr.DialWebTransport(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 201 || resp.Header.Get("WT-Protocol") != `"example"` {
		t.Fatalf("unexpected response: %v", resp)
	}
	select {
	case s := <-sessions:
		return c, s
	case <-ctx.Done():
		t.Fatal(ctx.Err())
		return nil, nil
	}
}

func TestWebTransportFlowAndSessions(t *testing.T) {
	tr, base, sessions := testWebTransport(t, &WebTransportLimits{InitialMaxData: 32, InitialMaxStreamsBidi: 1, InitialMaxStreamsUni: 1})
	tr.RequireWebTransportProtocol = true
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	c, s := dialWT(t, ctx, tr, base, sessions)
	c2, s2 := dialWT(t, ctx, tr, base, sessions)
	if c.ID() == c2.ID() || s2.ID() != c2.ID() {
		t.Fatal("CONNECT streams were not multiplexed")
	}
	key1, err := s.ExportKeyingMaterial("example", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := c.ExportKeyingMaterial("example", nil, 32)
	if err != nil || !bytes.Equal(key1, key2) {
		t.Fatalf("exporters disagree: %v", err)
	}
	key3, err := c2.ExportKeyingMaterial("example", nil, 32)
	if err != nil || bytes.Equal(key1, key3) {
		t.Fatal("exporters not scoped to sessions")
	}
	for _, data := range [][]byte{nil, {0xff, 'o', 'k'}} {
		if err := c2.SendDatagram(data); err != nil {
			t.Fatal(err)
		}
		got, err := s2.ReceiveDatagram(ctx)
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("datagram: %x, %v", got, err)
		}
	}
	first, err := s.OpenUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	blocked, stop := context.WithTimeout(ctx, 30*time.Millisecond)
	defer stop()
	if _, err = s.OpenUniStream(blocked); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second stream was not blocked: %v", err)
	}
	b, err := s.OpenStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The uni stream arrived first. A bidi accept must not consume it.
	other, err := c.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := c.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = first.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadAll(incoming); err != nil {
		t.Fatal(err)
	}
	next, err := s.OpenUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = next.Close()
	payload := bytes.Repeat([]byte("payload"), 32)
	result := make(chan error, 1)
	go func() {
		_, err := b.Write(payload)
		if err == nil {
			err = b.Close()
		}
		result <- err
	}()
	select {
	case err := <-result:
		t.Fatalf("oversized write didn't wait for credit: %v", err)
	case <-time.After(30 * time.Millisecond):
	}
	data, err := io.ReadAll(other)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("body = %x %v", data, err)
	}
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	if err = other.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err = io.ReadAll(b); err != nil {
		t.Fatal(err)
	}
	if err = s.Drain(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-c.Draining():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err = s.CloseWithError(42, "drained"); err != nil {
		t.Fatal(err)
	}
	info, err := c.WaitClosed(ctx)
	if err != nil || info.Code != 42 || info.Message != "drained" {
		t.Fatalf("close info = %+v %v", info, err)
	}
	if err = c2.CloseWithError(23, "bye"); err != nil {
		t.Fatal(err)
	}
	info, err = s2.WaitClosed(ctx)
	if err != nil || info.Code != 23 {
		t.Fatalf("second close info: %+v %v", info, err)
	}
}

func TestWebTransportReliableReset(t *testing.T) {
	tr, base, sessions := testWebTransport(t, &WebTransportLimits{InitialMaxData: 12, InitialMaxStreamsUni: 1})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, s := dialWT(t, ctx, tr, base, sessions)
	tx, err := c.OpenUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(tx, "head-and-end"); err != nil {
		t.Fatal(err)
	}
	if err = tx.CancelWriteAt(42, 4); err != nil {
		t.Fatal(err)
	}
	rx, err := s.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := io.ReadAll(rx)
	if err == nil || !bytes.HasPrefix(p, []byte("head")) {
		t.Fatalf("reliable bytes = %q %v", p, err)
	}
	if code, ok := rx.ResetCode(); !ok || code != 42 {
		t.Fatalf("reset code=%x %v", code, ok)
	}
	// Credit for the discarded suffix must be returned, too.
	tx2, err := c.OpenUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(tx2, "123456789012"); err != nil {
		t.Fatal(err)
	}
	_ = tx2.Close()
	rx2, err := s.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if data, err := io.ReadAll(rx2); err != nil || string(data) != "123456789012" {
		t.Fatalf("got %q %v", data, err)
	}
	_ = c.Close()
}

func TestWebTransportOriginAndProtocol(t *testing.T) {
	tr, base, sessions := testWebTransport(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequest(http.MethodConnect, base, nil)
	req.Header.Set("Origin", "https://other.invalid")
	if _, resp, err := tr.DialWebTransport(ctx, req); err == nil || resp == nil || resp.StatusCode != 403 {
		t.Fatalf("origin accepted: %v, %v", resp, err)
	}
	select {
	case <-sessions:
		t.Fatal("forbidden origin reached handler")
	default:
	}
	tr.RequireWebTransportProtocol = true
	req.Header.Del("Origin")
	if _, resp, err := tr.DialWebTransport(ctx, req); err == nil || resp == nil || resp.StatusCode != 201 {
		t.Fatalf("missing protocol accepted: %v, %v", resp, err)
	}
	srv := &Server{}
	req.Host = "test.invalid:443"
	for _, origin := range []string{"https://test.invalid#", "https://test.invalid/?", "http://test.invalid", "null", "https://other.invalid@test.invalid"} {
		req.Header.Set("Origin", origin)
		if srv.permitsOrigin(req) {
			t.Errorf("accepted malformed or untrusted origin %q", origin)
		}
	}
	req.Header.Set("Origin", "https://TEST.invalid")
	if !srv.permitsOrigin(req) {
		t.Error("same origin rejected")
	}
	req.Header.Add("Origin", "https://other.invalid")
	if srv.permitsOrigin(req) {
		t.Error("duplicate origin accepted")
	}
}

func TestWebTransportLimitValidation(t *testing.T) {
	f := newWTFlow(wtWindows{9, 1, 2}, wtWindows{4, 2, 1})
	for _, c := range []webtransport.Capsule{
		{Type: webtransport.MaxDataCapsuleType, Limit: 4},
		{Type: webtransport.MaxStreamsUniCapsuleType, Limit: 0},
		{Type: webtransport.MaxStreamsBidiCapsuleType, Limit: 1},
		{Type: webtransport.MaxStreamDataCapsuleType},
		{Type: webtransport.StreamDataBlockedCapsuleType},
	} {
		if err := f.apply(c); !errors.Is(err, webtransport.ErrInvalidFlowControl) {
			t.Fatalf("accepted %+v", c)
		}
	}
	st := &wtOwnedStream{link: &wtLink{flow: f}, readPrefix: 4}
	st.observe(13, false)
	st.observe(12, false)
	if f.received[wtData] != 9 || f.failed {
		t.Fatal("headers or duplicate bytes counted")
	}
	st.observe(14, true)
	if !f.failed {
		t.Fatal("accepted final size beyond available session credit")
	}
	f = newWTFlow(wtWindows{9, 1, 2}, wtWindows{4, 2, 1})
	if !f.incoming(wtBidi) || f.incoming(wtBidi) || !f.failed {
		t.Fatal("bidirectional limit not enforced")
	}
}

func TestWebTransportPendingSessionCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	tr, base, _ := testWebTransport(t, nil)
	req, _ := http.NewRequestWithContext(ctx, "CONNECT", base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	wt := cc.peer.webtransport
	stream, err := cc.peer.conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wt.routeStream(stream, false, nil, 4)
	wt.mu.Lock()
	pending := wt.pending[4]
	wt.mu.Unlock()
	if pending == nil {
		t.Fatal("missing pending stream")
	}
	wt.expirePending(4, &pendingSession{})
	wt.mu.Lock()
	retained := wt.pendingCount
	wt.mu.Unlock()
	if retained != 1 {
		t.Fatal("stale timer removed a newer session")
	}
	wt.expirePending(4, pending)
	wt.mu.Lock()
	defer wt.mu.Unlock()
	if wt.pendingCount != 0 || len(wt.pending) != 0 {
		t.Fatal("pending stream not released")
	}
}
