package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/server"
)

// TestAioquicH3Peer is driven by scripts/test-aioquic.py. The two peers
// exchange only UDP traffic, an ephemeral trust anchor and a port number.
func TestAioquicH3Peer(t *testing.T) {
	role := os.Getenv("LQUIC_H3_TEST_ROLE")
	if role == "" {
		t.Skip("run scripts/test-aioquic.py for external HTTP/3 interop")
	}
	version := lquic.QUICVersion1
	if os.Getenv("LQUIC_H3_TEST_VERSION") == "2" {
		version = lquic.QUICVersion2
	}
	q := &lquic.QUICConfig{}
	if err := lquic.ConfigureVersions(q, version); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	const count = 8
	payload := bytes.Repeat([]byte("h3-peer-"), 2048)
	switch role {
	case "server":
		cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
		if err != nil {
			t.Fatal(err)
		}
		cfg := ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})
		ep, err := server.New(server.Config{TLSConfig: cfg, Addr: "127.0.0.1:0", QUICConfig: q})
		if err != nil {
			t.Fatal(err)
		}
		if err = ep.Start(); err != nil {
			t.Fatal(err)
		}
		defer ep.Close()
		handled := make(chan string, count)
		srv := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			index := r.Header.Get("X-Index")
			if err != nil || r.TLS.NegotiatedProtocol != alpnH3 || r.Method != "POST" || r.URL.Path != "/echo" ||
				r.Header.Get("X-Shared") != "compression-test" || r.Trailer.Get("X-Check") != index || !bytes.Equal(body, payload) {
				http.Error(w, "invalid request", 400)
				return
			}
			w.Header().Set("X-Shared", "compression-test")
			w.Header().Set("Trailer", "X-Check")
			if _, err := w.Write(body); err != nil {
				return
			}
			w.Header().Set("X-Check", index)
			select {
			case handled <- index:
			case <-ctx.Done():
			}
		}), cfg, q)
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ep) }()
		fmt.Println("LISTEN", ep.Addr().String())
		seen := make(map[string]bool)
		for len(seen) < count {
			select {
			case index := <-handled:
				seen[index] = true
			case err := <-done:
				t.Fatal(err)
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		if err := srv.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != http.ErrServerClosed {
			t.Fatal(err)
		}
	case "client":
		addr, err := net.ResolveUDPAddr("udp4", os.Getenv("LQUIC_H3_TEST_ADDR"))
		if err != nil || !addr.IP.IsLoopback() {
			t.Fatal("expected loopback address")
		}
		roots := x509.NewCertPool()
		pem, err := os.ReadFile("cert.pem")
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			t.Fatal("invalid test certificate")
		}
		tr := NewTransport(&tls.Config{RootCAs: roots, ServerName: "localhost"}, q)
		defer tr.Close()
		var wg sync.WaitGroup
		send := func(i int) {
			index := strconv.Itoa(i)
			req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr.String()+"/echo", bytes.NewReader(payload))
			if err != nil {
				t.Error(err)
				return
			}
			req.Header.Set("X-Index", index)
			req.Header.Set("X-Shared", "compression-test")
			req.Trailer = http.Header{"X-Check": {index}}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != 200 || resp.TLS.NegotiatedProtocol != alpnH3 ||
				len(resp.TLS.VerifiedChains) == 0 || !bytes.Equal(body, payload) ||
				resp.Header.Get("X-Shared") != "compression-test" || resp.Trailer.Get("X-Check") != index {
				t.Errorf("exchange %d status=%d bytes=%d trailers=%v err=%v", i, resp.StatusCode, len(body), resp.Trailer, err)
			}
		}
		send(0)
		for i := 1; i < count; i++ {
			wg.Go(func() { send(i) })
		}
		wg.Wait()
	default:
		t.Fatal("unexpected peer role")
	}
}
