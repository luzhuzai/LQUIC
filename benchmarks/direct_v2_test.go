package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/server"
	quic "github.com/quic-go/quic-go"
)

// quic-go v0.66.0 sends no version_information. A server that supports
// the original v2 must keep that version even when it would prefer v1.
func TestQUICGoDirectV2(t *testing.T) {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	certs := ts.TLS.Certificates
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	for _, tc := range []struct {
		name   string
		config *lquic.QUICConfig
	}{
		{"default", nil},
		{"prefer-v1", &lquic.QUICConfig{Versions: []uint32{lquic.QUICVersion1, lquic.QUICVersion2}}},
		{"pinned-v2", &lquic.QUICConfig{Versions: []uint32{lquic.QUICVersion2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := server.New(server.Config{
				Addr: "127.0.0.1:0", QUICConfig: tc.config,
				TLSConfig: &tls.Config{Certificates: certs},
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Start(); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			client, err := quic.DialAddr(ctx, s.Addr().String(),
				&tls.Config{RootCAs: roots, NextProtos: []string{"lquic"}},
				&quic.Config{Versions: []quic.Version{quic.Version2}})
			if err != nil {
				t.Fatal(err)
			}
			defer client.CloseWithError(0, "")
			conn, err := s.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if err := lquic.AwaitHandshake(ctx, conn); err != nil {
				t.Fatal(err)
			}
			if client.ConnectionState().Version != quic.Version2 || conn.Version() != lquic.QUICVersion2 {
				t.Fatalf("unexpected versions: client %v, server %#x", client.ConnectionState().Version, conn.Version())
			}
			tx, err := client.OpenUniStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(tx, "direct-v2"); err != nil {
				t.Fatal(err)
			}
			if err := tx.Close(); err != nil {
				t.Fatal(err)
			}
			rx, err := conn.AcceptUniStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			deadline, _ := ctx.Deadline()
			if err := rx.SetReadDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(rx); err != nil || string(b) != "direct-v2" {
				t.Fatalf("received %q, err %v", b, err)
			}
		})
	}
}
