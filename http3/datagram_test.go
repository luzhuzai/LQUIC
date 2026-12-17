package http3

import (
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
)

// Use an endpoint without RESET_STREAM_AT: RFC 9297 is independent of
// WebTransport and needs only the RFC 9221 transport parameter.
func testDatagramHTTP(t *testing.T, h http.HandlerFunc) (*Transport, string) {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cfg := ConfigureTLSConfig(ts.TLS)
	ts.Close()
	q := &lquic.QUICConfig{EnableDatagrams: true}
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: cfg, QUICConfig: q})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	s := NewServer(h, cfg, q)
	s.ConnectHandler = h
	s.DatagramProtocols = []string{"echo-dgram"}
	done := make(chan struct{})
	go func() { defer close(done); _ = s.Serve(ep) }()
	tr := NewTransport(&tls.Config{InsecureSkipVerify: true}, q)
	t.Cleanup(func() { _ = tr.Close(); _ = ep.Close(); <-done })
	return tr, "https://" + ep.Addr().String()
}

func TestHTTPDatagramsWithoutWebTransport(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	tr, base := testDatagramHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		d, ok := RequestDatagrams(r)
		if !ok {
			http.Error(w, "not negotiated", 400)
			return
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		packet, err := d.Receive(ctx)
		if err != nil {
			return
		}
		if err = d.Send(append([]byte(r.URL.Path), packet...)); err != nil {
			t.Error(err)
		}
		_, _ = io.Copy(io.Discard, r.Body)
	})
	ordinary, _ := http.NewRequest("GET", base, nil)
	if _, _, err := WithDatagrams(ordinary); err == nil {
		t.Fatal("accepted GET")
	}
	var streams []*DatagramStream
	for _, path := range []string{"/a", "/b"} {
		r, w := io.Pipe()
		defer w.Close()
		req, _ := http.NewRequestWithContext(ctx, "CONNECT", base+path, r)
		req, err := WithConnectProtocol(req, "echo-dgram")
		if err != nil {
			t.Fatal(err)
		}
		req, d, err := WithDatagrams(req)
		if err != nil {
			t.Fatal(err)
		}
		if err = d.Send(nil); !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatal(resp.Status)
		}
		streams = append(streams, d)
	}
	if err := streams[1].Send([]byte("test")); err != nil {
		t.Fatal(err)
	}
	if err := streams[0].Send(nil); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"/a", "/btest"} {
		got, err := streams[i].Receive(ctx)
		if err != nil || string(got) != want {
			t.Fatalf("datagram %d = %q, %v", i, got, err)
		}
	}
}

func TestDatagramProtocolErrors(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
		code uint64
	}{
		{"truncated", []byte{0xc0}, errDatagram},
		{"overflow", []byte{0xd0, 0, 0, 0, 0, 0, 0, 0}, errDatagram},
		{"stream-limit", []byte{0x40, 100}, errID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, base := testDatagramHTTP(t, http.NotFound)
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
			cc, err := tr.acquire(req)
			if err != nil {
				t.Fatal(err)
			}
			defer tr.release(cc)
			if err = cc.peer.conn.SendDatagram(tc.raw); err != nil {
				t.Fatal(err)
			}
			expectRemoteH3Error(t, ctx, cc.peer.conn, tc.code)
		})
	}
}

func TestDatagramOnOrdinaryRequestIsStreamError(t *testing.T) {
	started := make(chan struct{})
	tr, base := testDatagramHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/wait" {
			close(started)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(204)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/wait", nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	st, err := cc.peer.conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = cc.peer.writeRequest(st, req); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if err = cc.peer.conn.SendDatagram([]byte{0, 1}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-st.ReadAborted():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if code, ok := st.ResetCode(); !ok || code != errDatagram {
		t.Fatalf("expected stream error %#x, got %#x", errDatagram, code)
	}
	req, _ = http.NewRequestWithContext(ctx, "GET", base+"/ok", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 || cc.peer.conn.Err() != nil {
		t.Fatal(resp.Status, cc.peer.conn.Err())
	}
}
