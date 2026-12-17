package client_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/routingcid"
	"github.com/luzhuzai/LQUIC/server"
)

type observedCache struct {
	client.TokenCache
	saved chan struct{}
}

func (c *observedCache) Put(key string, token []byte) {
	c.TokenCache.Put(key, token)
	select {
	case c.saved <- struct{}{}:
	default:
	}
}

func TestAddressTokenAvoidsSecondRetry(t *testing.T) {
	cache := &observedCache{TokenCache: client.NewTokenCache(1), saved: make(chan struct{}, 1)}
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}}, RequireAddressValidation: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for i := range 2 {
		cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, TokenCache: cache})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		if err := cl.ConnectContext(ctx); err != nil {
			t.Fatal(err)
		}
		conn, err := cl.Conn()
		if err != nil {
			t.Fatal(err)
		}
		params, ok := conn.PeerTransportParameters()
		if !ok || params.HasRetrySourceCID != (i == 0) {
			t.Fatalf("attempt %d, Retry=%t", i, params.HasRetrySourceCID)
		}
		select {
		case <-cache.saved:
		case <-ctx.Done():
			t.Fatal("server did not issue NEW_TOKEN")
		}
	}
}

func TestPreferredAddressAndRotatingLoadBalancerIDs(t *testing.T) {
	generator, err := routingcid.New(routingcid.Config{ServerID: []byte{1, 2, 3}, NonceLen: 13, ConfigID: 2, Key: make([]byte, 16)})
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{
		Addr: "127.0.0.1:0", PreferredIPv4: "127.0.0.1:0", ConnectionIDGenerator: generator,
		TLSConfig:                &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}},
		RequireAddressValidation: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err := cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	sconn, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, sconn); err != nil {
		t.Fatal(err)
	}
	params, ok := conn.PeerTransportParameters()
	if !ok || !params.HasStatelessResetToken || len(params.StatelessResetToken) != 16 || !params.HasPreferredAddress {
		t.Fatal("missing CID parameters")
	}
	checkCID := func(cid []byte) {
		t.Helper()
		sid, err := routingcid.Decode(cid, 2, 3, 13, make([]byte, 16))
		if err != nil || !bytes.Equal(sid, []byte{1, 2, 3}) {
			t.Fatalf("CID %x was not emitted by QUIC-LB: %x, %v", cid, sid, err)
		}
	}
	checkCID(params.RetrySourceCID)
	checkCID(params.InitialSourceCID)
	preferred, err := cl.PreferredAddress()
	if err != nil {
		t.Fatal(err)
	}
	p4, p6 := srv.PreferredAddresses()
	if p6 != nil || preferred.String() != p4.String() {
		t.Fatal("preferred address does not match bound listener")
	}
	if err := cl.MigrateToPreferredAddress(ctx); err != nil {
		t.Fatalf("preferred migration failed: %v, client=%v server=%v", err, conn.Err(), sconn.Err())
	}
	preferredCID := conn.DestinationConnectionID()
	if !bytes.Equal(preferredCID, params.PreferredAddress[25:25+int(params.PreferredAddress[24])]) {
		t.Fatal("migration did not use preferred CID")
	}
	checkCID(preferredCID)
	for sconn.ActivePath().Local.Port() != uint16(p4.Port) {
		select {
		case <-ctx.Done():
			t.Fatalf("server did not validate preferred path: %v, client=%v server=%v", sconn.ActivePath(), conn.Err(), sconn.Err())
		case <-time.After(5 * time.Millisecond):
		}
	}
	for range 5 {
		for {
			err := conn.RotateConnectionID()
			if err == nil {
				break
			}
			if !errors.Is(err, lquic.ErrNoSpareCID) {
				t.Fatal(err)
			}
			select {
			case <-ctx.Done():
				t.Fatalf("no replacement CID: %v, %v", conn.Err(), sconn.Err())
			case <-time.After(time.Millisecond):
			}
		}
		checkCID(conn.DestinationConnectionID())
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = stream.Write([]byte("after migration")); err != nil {
		t.Fatal(err)
	}
	if err = stream.Close(); err != nil {
		t.Fatal(err)
	}
	in, err := sconn.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept: %v, client=%v server=%v", err, conn.Err(), sconn.Err())
	}
	got, err := io.ReadAll(in)
	if err != nil || string(got) != "after migration" {
		t.Fatalf("read %q, %v", got, err)
	}
}

func TestStatelessResetAfterServerStateLoss(t *testing.T) {
	resetKey := [32]byte{1, 2, 3}
	config := server.Config{Addr: "127.0.0.1:0", StatelessResetKey: &resetKey, TLSConfig: &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}}}
	s, err := server.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	config.Addr = s.Addr().String()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{RemoteAddr: config.Addr, TLSConfig: &tls.Config{InsecureSkipVerify: true}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err := cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	for !conn.HandshakeConfirmed() {
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if err := conn.RotateConnectionID(); err != nil {
		t.Fatal(err)
	}
	// Ensure the replacement ID is usable on the old listener.
	sconn, err := s.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	write := func() {
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = stream.Write([]byte("state loss")); err != nil {
			t.Fatal(err)
		}
		if err = stream.Close(); err != nil {
			t.Fatal(err)
		}
	}
	write()
	if _, err = sconn.AcceptStream(ctx); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restarted, err := server.New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Start(); err != nil {
		t.Fatal(err)
	}
	defer restarted.Close()
	if conn.State() == lquic.StateEstablished {
		write()
	}
	for !errors.Is(conn.Err(), lquic.ErrStatelessReset) {
		select {
		case <-ctx.Done():
			t.Fatalf("reset not detected, state %v err %v", conn.State(), conn.Err())
		case <-time.After(time.Millisecond):
		}
	}
}

func TestInvalidPreferredAddressDoesNotLeakSocket(t *testing.T) {
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", PreferredIPv4: "0.0.0.0:0", TLSConfig: &tls.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if err := srv.Start(); err == nil {
		t.Fatal("advertised an unspecified address")
	}
	var noAddress net.Addr
	if srv.Addr() != noAddress {
		t.Fatal("server kept a failed listener")
	}
}
