package lquic_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/multipath"
	"github.com/luzhuzai/LQUIC/server"
)

func TestEndpointTimeoutConfig(t *testing.T) {
	q := lquic.NormalizeQUICConfig(nil)
	if q.HandshakeTimeout != 0 || q.KeepAlivePeriod != 0 {
		t.Fatal("explicit deadlines and keep-alives must default to off")
	}
	for _, d := range []time.Duration{-time.Second, time.Microsecond} {
		for _, cfg := range []lquic.QUICConfig{{HandshakeTimeout: d}, {KeepAlivePeriod: d}} {
			if err := cfg.Validate(); !errors.Is(err, lquic.ErrInvalidConfig) {
				t.Fatalf("accepted handshake timeout %v and keep-alive period %v: %v", cfg.HandshakeTimeout, cfg.KeepAlivePeriod, err)
			}
		}
	}
}

func TestHandshakeTimeoutClientInitial(t *testing.T) {
	// Bind a UDP socket that never responds, so the Initial exchange must
	// observe the same handshake budget as the later managed packet loop.
	sink, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	for _, callerFirst := range []bool{false, true} {
		q := &lquic.QUICConfig{HandshakeTimeout: 80 * time.Millisecond}
		if callerFirst {
			q.HandshakeTimeout = 2 * time.Second
		}
		cl, err := client.New(client.Config{
			RemoteAddr: sink.LocalAddr().String(), TLSConfig: &tls.Config{ServerName: "localhost"},
			QUICConfig: q, ConnectTimeout: 3 * time.Second,
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		if callerFirst {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 50*time.Millisecond)
			defer cancel()
		}
		err = cl.ConnectContext(ctx)
		_ = cl.Close()
		if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, lquic.ErrHandshakeTimeout) == callerFirst {
			t.Fatalf("wrong deadline cause, caller first %t: %v", callerFirst, err)
		}
	}
}

func TestHandshakeTimeoutServerIncompleteFlight(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	srv, err := server.New(server.Config{
		Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}},
		QUICConfig: &lquic.QUICConfig{HandshakeTimeout: 120 * time.Millisecond},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	sock, err := net.DialUDP("udp4", nil, srv.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	c, err := lquic.NewConnection(lquic.ConnConfig{
		Role: lquic.ClientRole, LocalConnID: []byte("client00"), PeerConnID: []byte("initial0"),
		TLSConfig: &tls.Config{ServerName: "localhost", NextProtos: []string{"lquic"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(nil)
	if err = c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for _, packet := range c.DrainDatagrams() {
		if _, err := sock.Write(packet); err != nil {
			t.Fatal(err)
		}
	}
	peer, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = lquic.AwaitHandshake(ctx, peer); !errors.Is(err, lquic.ErrHandshakeTimeout) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("incomplete handshake: %v", err)
	}
	if peer.State() != lquic.StateClosed {
		t.Fatalf("timed-out connection still active: %v", peer.State())
	}
}

func TestKeepAliveLoopback(t *testing.T) {
	for _, mode := range []string{"client", "server", "survivor"} {
		t.Run(mode, func(t *testing.T) {
			const idle = 400 * time.Millisecond
			a := &lquic.QUICConfig{MaxIdleTimeout: idle, HandshakeTimeout: idle}
			b := &lquic.QUICConfig{MaxIdleTimeout: idle, HandshakeTimeout: idle}
			if mode == "server" {
				b.KeepAlivePeriod = 45 * time.Millisecond
			} else {
				a.KeepAlivePeriod = 45 * time.Millisecond
			}
			if mode == "survivor" {
				a.Multipath = &multipath.Config{MaxPaths: 2}
				b.Multipath = &multipath.Config{MaxPaths: 2}
			}
			ctx, cl, local, peer := newNativePair(t, a, b)
			wait := func(ready func() bool) {
				t.Helper()
				for !ready() {
					select {
					case <-ctx.Done():
						t.Fatalf("waiting for alternate path: %v, %v", local.Err(), peer.Err())
					case <-time.After(5 * time.Millisecond):
					}
				}
			}
			if mode == "survivor" {
				if _, err := cl.AddPath(ctx, nil); err != nil {
					t.Fatal(err)
				}
				wait(func() bool { return len(peer.Paths()) > 1 && peer.Paths()[1].State == multipath.PathValidated })
				if err := local.ClosePath(0, 0); err != nil {
					t.Fatal(err)
				}
				wait(func() bool { return peer.Paths()[0].State == multipath.PathAbandoned })
			}
			sender, receiver := local, peer
			if mode == "server" {
				sender, receiver = peer, local
			}
			before := sender.Stats().KeepAliveProbes
			// Wait beyond both configured deadlines. The handshake has
			// completed and only repeated PING/ACK traffic prevents idleness.
			time.Sleep(idle + 200*time.Millisecond)
			if sender.Stats().KeepAliveProbes < before+2 || receiver.Stats().KeepAliveProbes != 0 {
				t.Fatalf("keep-alive activity: sender %+v, receiver %+v", sender.Stats(), receiver.Stats())
			}
			exchange(t, ctx, sender, receiver, []byte("after inactivity"))
		})
	}
}
