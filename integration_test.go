package lquic_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
)

func TestQUICStreamRoundTrip(t *testing.T) {
	cert := testCertificate(t)
	srv, err := server.New(server.Config{
		Addr:      "127.0.0.1:0",
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{
		RemoteAddr: srv.Addr().String(),
		TLSConfig:  &tls.Config{InsecureSkipVerify: true}, // test uses an ephemeral self-signed cert
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	conn, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, conn); err != nil {
		t.Fatal(err)
	}
	serverConn, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	clientStream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := clientStream.Write([]byte("request")); err != nil {
		t.Fatal(err)
	}
	if err := clientStream.Close(); err != nil {
		t.Fatal(err)
	}
	serverStream, err := serverConn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept server stream: %v; server connection: %v", err, serverConn.Err())
	}
	request, err := io.ReadAll(serverStream)
	if err != nil {
		t.Fatal(err)
	}
	if string(request) != "request" {
		t.Fatalf("received %q, want request", request)
	}
	if _, err := serverStream.Write([]byte("response")); err != nil {
		t.Fatal(err)
	}
	if err := serverStream.Close(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(clientStream)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "response" {
		t.Fatalf("received %q, want response", response)
	}
}

func TestHTTP3RoundTrip(t *testing.T) {
	cert := testCertificate(t)
	endpoint, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})})
	if err != nil {
		t.Fatal(err)
	}
	if err := endpoint.Start(); err != nil {
		t.Fatal(err)
	}
	address := endpoint.Addr().String()
	h3Server := http3.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello http/3")
	}), nil, nil)
	serveDone := make(chan error, 1)
	go func() { serveDone <- h3Server.Serve(endpoint) }()
	t.Cleanup(func() {
		_ = h3Server.Close()
		_ = endpoint.Close()
		select {
		case <-serveDone:
		case <-time.After(time.Second):
		}
	})
	transport := http3.NewTransport(&tls.Config{InsecureSkipVerify: true}, nil) // test uses an ephemeral self-signed cert
	t.Cleanup(func() { _ = transport.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+address+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ProtoMajor != 3 || string(body) != "hello http/3" {
		t.Fatalf("got protocol %q and body %q", resp.Proto, body)
	}
}

func testCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
