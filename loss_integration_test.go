package lquic_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"sync/atomic"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/server"
)

// Exercise real encrypted packets through a userspace UDP link. The proxy
// sees only invariant headers. Its drops include the first client Initial
// and several full-sized packets from a long stream.
func TestUDPLossReorderingAndKeyUpdate(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	q := &lquic.QUICConfig{InitialMaxData: 16384, InitialMaxStreamDataUni: 8192, InitialMaxStreamsUni: 1}
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}, QUICConfig: q})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	remote := srv.Addr().(*net.UDPAddr)
	proxy, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var drops, reordered, duplicates atomic.Int32
	stopped := make(chan struct{})
	defer func() { _ = proxy.Close(); <-stopped }()
	go func() {
		defer close(stopped)
		buf := make([]byte, 65535)
		var source *net.UDPAddr
		var held []byte
		count := 0
		for {
			n, from, e := proxy.ReadFromUDP(buf)
			if e != nil {
				return
			}
			if from.Port == remote.Port {
				if source != nil {
					_, _ = proxy.WriteToUDP(buf[:n], source)
				}
				continue
			}
			source = from
			h, _, e := wire.ParseHeader(buf[:n], 8)
			if e != nil {
				continue
			}
			if h.Type == wire.PacketInitial && drops.Load() == 0 {
				drops.Add(1)
				continue
			}
			if h.Type == wire.PacketOneRTT && n > 800 {
				count++
				switch count {
				case 4, 17, 28:
					drops.Add(1)
					continue
				case 6, 21:
					held = bytes.Clone(buf[:n])
					continue
				case 12:
					_, _ = proxy.WriteToUDP(buf[:n], remote)
					duplicates.Add(1)
				}
			}
			_, _ = proxy.WriteToUDP(buf[:n], remote)
			if held != nil {
				_, _ = proxy.WriteToUDP(held, remote)
				held = nil
				reordered.Add(1)
			}
		}
	}()
	cl, err := client.New(client.Config{RemoteAddr: proxy.LocalAddr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, QUICConfig: q})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	a, _ := cl.Conn()
	b, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Keep more than 100 packets in the test even when discovery confirms
	// a 4096-byte path. The impairment schedule and packet floor stay intact.
	exchange(t, ctx, a, b, bytes.Repeat([]byte("reassemble"), 45000))
	if drops.Load() != 4 || reordered.Load() != 2 || duplicates.Load() != 1 {
		t.Fatal("did not exercise all impairments")
	}
	if err = a.InitiateKeyUpdate(); err != nil {
		t.Fatal(err)
	}
	exchange(t, ctx, a, b, []byte("new key phase"))
	exchange(t, ctx, b, a, []byte("reverse direction"))
	stats := a.Stats()
	if stats.State != lquic.StateEstablished || stats.KeyUpdates != 1 || stats.PacketsReceived == 0 ||
		stats.PacketsSent < 100 || stats.BytesSent < 450000 || stats.LostPackets == 0 ||
		stats.CongestionWindow <= 0 || stats.SmoothedRTT <= 0 || stats.PacingBytesPerSecond <= 0 {
		t.Fatalf("invalid transport statistics after loss recovery: %+v", stats)
	}
}
