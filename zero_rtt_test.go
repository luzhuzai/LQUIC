package lquic_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/server"
)

type observedSessionCache struct {
	cache tls.ClientSessionCache
	puts  chan struct{}
}

func (c *observedSessionCache) Get(sessionKey string) (*tls.ClientSessionState, bool) {
	return c.cache.Get(sessionKey)
}

func (c *observedSessionCache) Put(sessionKey string, cs *tls.ClientSessionState) {
	c.cache.Put(sessionKey, cs)
	select {
	case c.puts <- struct{}{}:
	default:
	}
}

func TestZeroRTTResumption(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	srv, err := server.New(server.Config{
		Addr:            "127.0.0.1:0",
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}},
		Enable0RTT:      true,
		EarlyDataPolicy: func(*tls.SessionState) bool { return true },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cache := &observedSessionCache{cache: tls.NewLRUClientSessionCache(8), puts: make(chan struct{}, 2)}
	newClient := func() *client.Client {
		c, err := client.New(client.Config{
			RemoteAddr: srv.Addr().String(),
			TLSConfig: &tls.Config{
				InsecureSkipVerify: true, // test uses an ephemeral self-signed certificate
			},
			Enable0RTT:   true,
			SessionCache: cache,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	first := newClient()
	if err := first.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	firstConn, err := first.Conn()
	if err != nil {
		t.Fatal(err)
	}
	firstServerConn, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, firstConn); err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, firstServerConn); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cache.puts:
	case <-ctx.Done():
		t.Fatalf("TLS session ticket was not cached: client=%v server=%v", firstConn.Err(), firstServerConn.Err())
	}
	_ = first.Close()
	_ = firstServerConn.CloseWithError(0, "first connection complete")

	second := newClient()
	if err := second.SubmitReplaySafeEarlyStream([]byte("early data")); err != nil {
		t.Fatal(err)
	}
	if err := second.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	secondConn, err := second.Conn()
	if err != nil {
		t.Fatal(err)
	}
	secondServerConn, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer secondServerConn.CloseWithError(0, "test complete")

	serverStream, err := secondServerConn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(serverStream)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "early data" {
		t.Fatalf("received %q, want early data", data)
	}
	if !serverStream.WasEarlyData() {
		t.Fatal("server stream was not marked as accepted early data")
	}
	if err := lquic.AwaitHandshake(ctx, secondConn); err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, secondServerConn); err != nil {
		t.Fatal(err)
	}
	if !secondConn.TLSConnectionState().DidResume || !secondServerConn.TLSConnectionState().DidResume {
		t.Fatalf("TLS session was not resumed: client=%v server=%v", secondConn.TLSConnectionState().DidResume, secondServerConn.TLSConnectionState().DidResume)
	}
}

func TestZeroRTTRejectionRetransmitsReplaySafeStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	srv, err := server.New(server.Config{
		Addr:            "127.0.0.1:0",
		TLSConfig:       &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}},
		Enable0RTT:      true,
		EarlyDataPolicy: func(*tls.SessionState) bool { return false },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	cache := &observedSessionCache{cache: tls.NewLRUClientSessionCache(8), puts: make(chan struct{}, 2)}
	newClient := func() *client.Client {
		c, err := client.New(client.Config{
			RemoteAddr:   srv.Addr().String(),
			TLSConfig:    &tls.Config{InsecureSkipVerify: true},
			Enable0RTT:   true,
			SessionCache: cache,
		})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}

	first := newClient()
	if err := first.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	firstConn, err := first.Conn()
	if err != nil {
		t.Fatal(err)
	}
	firstServerConn, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, firstConn); err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, firstServerConn); err != nil {
		t.Fatal(err)
	}
	select {
	case <-cache.puts:
	case <-ctx.Done():
		t.Fatal("TLS session ticket was not cached")
	}
	_ = first.Close()
	_ = firstServerConn.CloseWithError(0, "first connection complete")

	second := newClient()
	if err := second.SubmitReplaySafeEarlyStream([]byte("rejected early data")); err != nil {
		t.Fatal(err)
	}
	if err := second.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	secondConn, err := second.Conn()
	if err != nil {
		t.Fatal(err)
	}
	secondServerConn, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer secondServerConn.CloseWithError(0, "test complete")
	if err := lquic.AwaitHandshake(ctx, secondConn); err != nil {
		t.Fatal(err)
	}
	if err := lquic.AwaitHandshake(ctx, secondServerConn); err != nil {
		t.Fatal(err)
	}
	stream, err := secondServerConn.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(stream)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "rejected early data" {
		t.Fatalf("received %q after early-data rejection", data)
	}
	if stream.WasEarlyData() {
		t.Fatal("server marked a retransmitted 1-RTT stream as early data")
	}
}

// Restart with the same TLS ticket key and smaller transport limits. TLS can
// resume, but both peers must discard the speculative stream credit.
func TestZeroRTTRejectedWithSmallerWindows(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	cache := &observedSessionCache{cache: tls.NewLRUClientSessionCache(4), puts: make(chan struct{}, 4)}
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, SessionTicketKey: [32]byte{23}}
	data := bytes.Repeat([]byte("replay-safe"), 3800)
	for i := range 2 {
		config := &lquic.QUICConfig{}
		if i > 0 {
			config.InitialMaxData = 8192
			config.InitialMaxStreamDataBidiRemote = 4096
		}
		srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: tlsConfig, QUICConfig: config, Enable0RTT: true, EarlyDataPolicy: func(*tls.SessionState) bool { return true }})
		if err != nil {
			t.Fatal(err)
		}
		if err = srv.Start(); err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, Enable0RTT: true, SessionCache: cache})
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		if i > 0 {
			if err = cl.SubmitReplaySafeEarlyStream(data); err != nil {
				t.Fatal(err)
			}
		}
		if err = cl.ConnectContext(ctx); err != nil {
			t.Fatal(err)
		}
		c, _ := cl.Conn()
		peer, err := srv.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			select {
			case <-cache.puts:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
			_ = cl.Close()
			_ = srv.Close()
			continue
		}
		if !c.TLSConnectionState().DidResume || c.Used0RTT() {
			t.Fatalf("resumed %v early %v", c.TLSConnectionState().DidResume, c.Used0RTT())
		}
		st, err := peer.AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
		defer stop()
		got, err := io.ReadAll(st)
		if err != nil || !bytes.Equal(got, data) || st.WasEarlyData() {
			t.Fatalf("received %d, early %v, %v, peer %v", len(got), st.WasEarlyData(), err, peer.Err())
		}
	}
}
