package http3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/server"
)

// TestAioquicHTTPDatagramPeer is driven by scripts/test-aioquic.py.
// A reliable DATA exchange after the HTTP Datagram proves both peers
// kept the CONNECT request stream open and agreed on its association.
func TestAioquicHTTPDatagramPeer(t *testing.T) {
	role := os.Getenv("LQUIC_H3_TEST_ROLE")
	if role == "" {
		t.Skip("run scripts/test-aioquic.py for external HTTP Datagram interop")
	}
	version := lquic.QUICVersion1
	if os.Getenv("LQUIC_H3_TEST_VERSION") == "2" {
		version = lquic.QUICVersion2
	}
	q := &lquic.QUICConfig{EnableDatagrams: true}
	if err := lquic.ConfigureVersions(q, version); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	switch role {
	case "server":
		cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
		if err != nil {
			t.Fatal(err)
		}
		cfg := ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})
		// Pass the UDP endpoint directly, without WebTransport's reliable reset.
		ep, err := server.New(server.Config{TLSConfig: cfg, Addr: "127.0.0.1:0", QUICConfig: q})
		if err != nil {
			t.Fatal(err)
		}
		if err = ep.Start(); err != nil {
			t.Fatal(err)
		}
		defer ep.Close()
		srv := NewServer(http.NotFoundHandler(), cfg, q)
		srv.DatagramProtocols = []string{"echo-dgram"}
		handled := make(chan error, 1)
		srv.ConnectHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case handled <- serveAioquicDatagram(ctx, w, r):
			case <-ctx.Done():
			}
		})
		done := make(chan error, 1)
		go func() { done <- srv.Serve(ep) }()
		fmt.Println("LISTEN", ep.Addr().String())
		select {
		case err = <-handled:
			if err != nil {
				t.Fatal(err)
			}
		case err = <-done:
			t.Fatal(err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if err = srv.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
		select {
		case err = <-done:
			if err != http.ErrServerClosed {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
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
		reader, writer := io.Pipe()
		defer writer.Close()
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, "https://"+addr.String()+"/datagram", reader)
		if err != nil {
			t.Fatal(err)
		}
		req, err = WithConnectProtocol(req, "echo-dgram")
		if err != nil {
			t.Fatal(err)
		}
		req, d, err := WithDatagrams(req)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.TLS == nil || resp.TLS.NegotiatedProtocol != alpnH3 || len(resp.TLS.VerifiedChains) == 0 {
			t.Fatalf("unverified HTTP/3 CONNECT or bad status: %s", resp.Status)
		}
		if err = d.Send([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		if got, err := d.Receive(ctx); err != nil || string(got) != "pong" {
			t.Fatalf("DATAGRAM %q, %v", got, err)
		}
		if _, err = io.WriteString(writer, "done"); err != nil {
			t.Fatal(err)
		}
		if err = writer.Close(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(io.LimitReader(resp.Body, 4)); err != nil || string(got) != "ack" {
			t.Fatalf("DATA %q, %v", got, err)
		}
		if err = tr.Shutdown(ctx); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unexpected peer role")
	}
}

func serveAioquicDatagram(ctx context.Context, w http.ResponseWriter, r *http.Request) error {
	d, ok := RequestDatagrams(r)
	if !ok || r.Method != http.MethodConnect || ConnectProtocol(r) != "echo-dgram" || r.URL.Path != "/datagram" || r.TLS == nil || r.TLS.NegotiatedProtocol != alpnH3 {
		http.Error(w, "invalid CONNECT", http.StatusBadRequest)
		return fmt.Errorf("invalid HTTP Datagram CONNECT: %s %q", r.Method, r.URL.Path)
	}
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return err
	}
	if got, err := d.Receive(ctx); err != nil || string(got) != "ping" {
		return fmt.Errorf("DATAGRAM %q, %v", got, err)
	}
	if err := d.Send([]byte("pong")); err != nil {
		return err
	}
	if got, err := io.ReadAll(io.LimitReader(r.Body, 5)); err != nil || string(got) != "done" {
		return fmt.Errorf("DATA %q, %v", got, err)
	}
	_, err := io.WriteString(w, "ack")
	return err
}
