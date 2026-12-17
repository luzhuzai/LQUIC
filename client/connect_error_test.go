package client

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func checkConnectError(t *testing.T, err error, stage ConnectStage, cause error) {
	t.Helper()
	var attempt *ConnectError
	if !errors.As(err, &attempt) || attempt.Stage != stage {
		t.Fatalf("expected %s error, got %T: %v", stage, err, err)
	}
	if cause != nil && !errors.Is(err, cause) {
		t.Fatalf("expected cause %v, got %v", cause, err)
	}
}

func TestConnectErrorAddress(t *testing.T) {
	cl, err := New(Config{RemoteAddr: "bad address", TLSConfig: &tls.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	err = cl.Connect()
	checkConnectError(t, err, StageResolve, nil)
	var address *net.AddrError
	if !errors.As(err, &address) {
		t.Fatalf("address error lost: %v", err)
	}
}

func TestResolveUDPAddrLiteral(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:443", "[::1]:443", "[fe80::123%loopback]:9000"} {
		got, err := resolveUDPAddr(t.Context(), nil, addr)
		if err != nil || got.String() != addr {
			t.Fatalf("resolve %s: %v, %v", addr, got, err)
		}
	}
}

func TestConnectContextResolverCancellation(t *testing.T) {
	// Block the resolver locally. No packets are sent to a DNS server.
	for _, how := range []string{"cancel", "close", "deadline"} {
		started := make(chan struct{})
		var once sync.Once
		resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			once.Do(func() { close(started) })
			<-ctx.Done()
			return nil, ctx.Err()
		}}
		cl, err := New(Config{RemoteAddr: "cancel-test.example.:443", TLSConfig: &tls.Config{}, Resolver: resolver})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		timeout := 5 * time.Second
		if how == "deadline" {
			timeout = 150 * time.Millisecond
		}
		ctx, cancel := context.WithTimeout(t.Context(), timeout)
		t.Cleanup(cancel)
		result := make(chan error, 1)
		go func() { result <- cl.ConnectContext(ctx) }()
		select {
		case <-started:
		case err := <-result:
			t.Fatalf("DNS lookup ended before cancellation: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		want := context.Canceled
		switch how {
		case "close":
			_ = cl.Close()
		case "cancel":
			cancel()
		case "deadline":
			want = context.DeadlineExceeded
		}
		select {
		case err := <-result:
			checkConnectError(t, err, StageResolve, want)
		case <-time.After(time.Second):
			t.Fatal("connection still waiting on DNS after cancellation")
		}
	}
}

func TestConnectHandshakeDeadline(t *testing.T) {
	// An open socket that doesn't answer ensures a timeout, not an ICMP error.
	udp, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for _, explicit := range []bool{false, true} {
		cl, err := New(Config{
			RemoteAddr: udp.LocalAddr().String(), TLSConfig: &tls.Config{},
			ConnectTimeout: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		if explicit {
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			err = cl.ConnectContext(ctx)
			cancel()
		} else {
			err = cl.Connect()
		}
		checkConnectError(t, err, StageHandshake, context.DeadlineExceeded)
	}
}

func TestInitialTimerWhileReadingUnusablePackets(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	cl, err := New(Config{
		RemoteAddr: peer.LocalAddr().String(),
		// Keep the first ClientHello within one Initial.
		TLSConfig: &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	done := make(chan error, 1)
	go func() { done <- cl.ConnectContext(ctx) }()
	defer func() {
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("expected cancellation after the probe, got %v", err)
		}
	}()
	if err := peer.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [2048]byte
	n, addr, err := peer.ReadFromUDP(packet[:])
	if err != nil {
		t.Fatal(err)
	}
	initial, _, err := wire.ParseHeader(packet[:n], 0)
	if err != nil {
		t.Fatal(err)
	}
	// A Version Negotiation packet listing the offered version is ignored.
	// Repeated copies must not postpone retransmission of the lost Initial.
	unusable, err := wire.EncodeVersionNegotiation(initial.SrcConnID, initial.DestConnID, []wire.Version{initial.Version})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		tick := time.NewTicker(3 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				_, _ = peer.WriteToUDP(unusable, addr)
			}
		}
	}()
	n, _, err = peer.ReadFromUDP(packet[:])
	if err != nil {
		t.Fatalf("missing Initial probe despite continued inbound traffic: %v", err)
	}
	probe, _, err := wire.ParseHeader(packet[:n], 0)
	if err != nil || n < 1200 || probe.Type != wire.PacketInitial || probe.Version != initial.Version {
		t.Fatal("invalid Initial probe")
	}
}
