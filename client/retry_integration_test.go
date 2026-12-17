package client_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/server"
)

func TestAddressValidatedRetryHandshake(t *testing.T) {
	cert := retryTestCertificate(t)
	for _, version := range []uint32{1, 0x6b3343cf} {
		t.Run(fmt.Sprintf("version_%x", version), func(t *testing.T) {
			endpoint, err := server.New(server.Config{
				Addr:                     "127.0.0.1:0",
				TLSConfig:                &tls.Config{Certificates: []tls.Certificate{cert}},
				RequireAddressValidation: true,
			})
			if err != nil {
				t.Fatal(err)
			}
			if err := endpoint.Start(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = endpoint.Close() })

			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			cl, err := client.New(client.Config{
				RemoteAddr: endpoint.Addr().String(),
				TLSConfig:  &tls.Config{InsecureSkipVerify: true}, // test certificate is self-signed
				QUICConfig: &lquic.QUICConfig{QUICVersion: version},
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = cl.Close() })
			if err := cl.ConnectContext(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := endpoint.Accept(ctx); err != nil {
				t.Fatal(err)
			}
			conn, err := cl.Conn()
			if err != nil {
				t.Fatal(err)
			}
			params, ok := conn.PeerTransportParameters()
			if !ok {
				t.Fatal("server transport parameters were not received")
			}
			if !params.HasOriginalDestinationCID || len(params.OriginalDestinationCID) == 0 {
				t.Fatal("server omitted the original_destination_connection_id from Retry")
			}
			if !params.HasRetrySourceCID || len(params.RetrySourceCID) == 0 {
				t.Fatal("server omitted retry_source_connection_id")
			}
			if len(params.InitialSourceCID) == 0 || bytes.Equal(params.InitialSourceCID, params.RetrySourceCID) {
				t.Fatalf("server did not issue a fresh initial_source_connection_id after Retry: %x", params.InitialSourceCID)
			}
			if bytes.Equal(params.OriginalDestinationCID, params.RetrySourceCID) {
				t.Fatal("Retry SCID did not replace the original destination CID")
			}
		})
	}
}

func retryTestCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
