package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/server"
)

func TestSettingsLimitsAndLayout(t *testing.T) {
	var b bytes.Buffer
	for _, tc := range []struct {
		raw  []byte
		code uint64
	}{
		{[]byte{0}, errMissingSettings},
		{[]byte{4, 1, 1}, errFrame},
		{[]byte{4, 2, 1, 0x40}, errFrame},
		{[]byte{4, 2, 0, 1}, errSettings},
		{[]byte{4, 2, 8, 2}, errSettings},
		{[]byte{4, 2, 0x33, 2}, errSettings},
		{[]byte{4, 2, 1}, errClosedCriticalStream},
		{[]byte{4, 0x50, 1}, errExcessiveLoad},
	} {
		_, err := readSettings(bytes.NewReader(tc.raw))
		if err == nil || settingsErrorCode(err) != tc.code {
			t.Errorf("%x: got %v code %#x, want %#x", tc.raw, err, settingsErrorCode(err), tc.code)
		}
	}
	var payload []byte
	for i := 0; i <= maxSettingsCount; i++ {
		payload, _ = appendHTTP3Varint(payload, uint64(0x21+31*i))
		payload = append(payload, 0)
	}
	_ = writeFrame(&b, frameSettings, payload)
	if _, err := readSettings(&b); !errors.Is(err, errSettingsSize) {
		t.Fatal(err)
	}
	if _, err := readSettings(bytes.NewReader([]byte{4, 2, 0x21, 1})); err != nil {
		t.Fatal(err)
	}
}

func FuzzHTTP3Settings(f *testing.F) {
	for _, seed := range [][]byte{{4, 0}, {4, 2, 1, 1}, {4, 2, 0x21, 0}, {4, 2, 8, 2}, {4, 3, 1, 0x40, 0x1}} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		settings, err := readSettings(bytes.NewReader(data))
		if err == nil && len(settings) > maxSettingsCount {
			t.Fatal("unbounded SETTINGS payload")
		}
	})
}

func rawH3(t *testing.T, timeout time.Duration) (*lquic.Conn, context.Context) {
	t.Helper()
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	cfg := ConfigureTLSConfig(ts.TLS)
	ts.Close()
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(http.NotFoundHandler(), cfg, nil)
	srv.SettingsTimeout = timeout
	go func() { _ = srv.Serve(ep) }()
	cl, err := client.New(client.Config{RemoteAddr: ep.Addr().String(), TLSConfig: ConfigureTLSConfig(&tls.Config{RootCAs: roots, ServerName: "127.0.0.1"})})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(func() { cancel(); _ = cl.Close(); _ = ep.Close() })
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	return conn, ctx
}

func expectRemoteH3Error(t *testing.T, ctx context.Context, conn *lquic.Conn, want uint64) {
	t.Helper()
	select {
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	case <-conn.Done():
	}
	var closeErr *lquic.ConnectionCloseError
	if !errors.As(conn.Err(), &closeErr) || !closeErr.Remote || !closeErr.Application || closeErr.Code != want {
		t.Fatalf("want peer HTTP/3 error %#x, got %v", want, conn.Err())
	}
}

func TestRemoteControlErrors(t *testing.T) {
	for _, tc := range []struct {
		name    string
		streams [][]byte
		code    uint64
	}{
		{"timeout", nil, errMissingSettings},
		{"missing", [][]byte{{0, 1, 0}}, errMissingSettings},
		{"reserved-setting", [][]byte{{0, 4, 2, 0, 1}}, errSettings},
		{"incomplete-setting", [][]byte{{0, 4, 1, 8}}, errFrame},
		{"second-settings", [][]byte{{0, 4, 0, 4, 0}}, errFrameUnexpected},
		{"second-control", [][]byte{{0, 4, 0}, {0, 4, 0}}, errStreamCreation},
		{"second-encoder", [][]byte{{0, 4, 0}, {2}, {2}}, errStreamCreation},
		{"client-push", [][]byte{{0, 4, 0}, {1}}, errStreamCreation},
		{"bad-goaway", [][]byte{{0, 4, 0, 7, 2, 0, 0}}, errFrame},
		{"increasing-goaway", [][]byte{{0, 4, 0, 7, 1, 0, 7, 1, 1}}, errID},
		{"skip-extension", [][]byte{{0, 4, 0, 0x21, 2, 0xaa, 0xbb, 0x2, 0}}, errFrameUnexpected},
		{"unpromised-push", [][]byte{{0, 4, 0, 0x80, 0x0f, 0x07, 0x01, 1, 0}}, errID},
		{"non-request", [][]byte{{0, 4, 0, 0x80, 0x0f, 0x07, 0, 1, 1}}, errID},
		{"stream-limit", [][]byte{{0, 4, 0, 0x80, 0x0f, 0x07, 0, 2, 0x41, 0x90}}, errID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			timeout := 2 * time.Second
			if tc.streams == nil {
				timeout = 50 * time.Millisecond
			}
			conn, ctx := rawH3(t, timeout)
			for _, data := range tc.streams {
				st, err := conn.OpenUniStreamSync(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = st.Write(data); err != nil {
					t.Fatal(err)
				}
			}
			expectRemoteH3Error(t, ctx, conn, tc.code)
		})
	}
}

func TestCriticalStreamStopSending(t *testing.T) {
	for _, typ := range []uint64{streamControl, streamQPACKEncoder, streamQPACKDecoder} {
		t.Run(fmt.Sprint(typ), func(t *testing.T) {
			conn, ctx := rawH3(t, 2*time.Second)
			control, err := conn.OpenUniStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = control.Write([]byte{0, 4, 0}); err != nil {
				t.Fatal(err)
			}
			for {
				st, err := conn.AcceptUniStream(ctx)
				if err != nil {
					t.Fatal(err)
				}
				got, err := readVarint(st)
				if err != nil {
					t.Fatal(err)
				}
				if got == typ {
					if err = st.CancelRead(errNoError); err != nil {
						t.Fatal(err)
					}
					break
				}
			}
			expectRemoteH3Error(t, ctx, conn, errClosedCriticalStream)
		})
	}
}

func TestOriginFrameAndMisdirectedRequest(t *testing.T) {
	var p peerControlState
	p.authority = "EXAMPLE.org:443"
	if err := p.addOrigins([]byte{0, 1, 'x', 0, 10, 'h', 't', 't', 'p', 's', ':', '/', '/', 'o', 'k'}); err != nil {
		t.Fatal(err)
	}
	if len(p.origins) != 2 {
		t.Fatal(p.origins)
	}
	if err := p.addOrigins([]byte{0, 2, 'x'}); err == nil {
		t.Fatal("accepted truncated origin")
	}
	for _, bad := range []string{"https://u@a", "https://*.example", "https://a/", "https://a:0", "https://a:65536", "https://a?", "https://a#", "http://a", "https://[not-an-ip]"} {
		if _, ok := parseOrigin(bad); ok {
			t.Error("invalid advertised origin", bad)
		}
	}
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if r.RemoteAddr == "" || r.Context().Value(http.LocalAddrContextKey) == nil {
			t.Error("missing endpoint metadata")
		}
		if r.URL.Path == "/421" {
			w.WriteHeader(421)
			return
		}
		w.WriteHeader(204)
	}, func(s *Server) { s.Origins = []string{"https://static.example:443", "https://[::1]:8443"} })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	u, _ := url.Parse(base)
	for _, code := range []int{204, 421} {
		req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("%s/%d", base, code), nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != code {
			t.Fatal(resp.Status, err)
		}
		if code == 421 {
			if tr.Origins(u.Host) != nil {
				t.Error("421 left connection in pool")
			}
			continue
		}
		for len(tr.Origins(u.Host)) != 3 {
			select {
			case <-ctx.Done():
				t.Fatal(tr.Origins(u.Host))
			case <-time.After(time.Millisecond):
			}
		}
		if origins := tr.Origins(u.Host); !slices.Contains(origins, base) || !slices.Contains(origins, "https://static.example") || !slices.Contains(origins, "https://[::1]:8443") {
			t.Fatal(origins)
		}
	}
}

func TestRequestHeaderTimeoutAndIncomplete(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "ok") }, func(s *Server) { s.ReadHeaderTimeout = 100 * time.Millisecond })
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	cc, err := tr.acquire(req)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	for _, slow := range []bool{false, true} {
		st, err := cc.peer.conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if slow {
			_, err = st.Write([]byte{1, 10, 0})
		} else {
			err = st.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-st.ReadAborted():
		}
		if code, ok := st.ResetCode(); !ok || code != errRequestIncomplete {
			t.Fatalf("slow %v reset %#x: %v", slow, code, ok)
		}
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil || strings.TrimSpace(string(b)) != "ok" || cc.peer.conn.Err() != nil {
		t.Fatalf("other stream: %q %v %v", b, err, cc.peer.conn.Err())
	}
}

func TestOriginUsesSNIAndSocketPort(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }, func(s *Server) { s.Origins = []string{} })
	tr.TLSClientConfig.ServerName = "localhost"
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	awaitH3State(t, ctx, func() bool { return len(tr.Origins(req.URL.Host)) > 0 })
	if got := tr.Origins(req.URL.Host); !slices.Equal(got, []string{"https://localhost:" + req.URL.Port()}) {
		t.Fatal(got)
	}
	if tr.Origins("localhost:"+req.URL.Port()) != nil {
		t.Fatal("advertisement changed connection pool routing")
	}
}
