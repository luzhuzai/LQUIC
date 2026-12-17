package metrics

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
)

func TestNativeSources(t *testing.T) {
	h3 := &http3.Server{}
	original := scrape(NewHandler(nil, h3), http.MethodGet).Body.String()
	empty := NewHandlerWithNativeServers(nil, []*server.Server{nil}, h3)
	if got := scrape(empty, http.MethodGet).Body.String(); got != original {
		t.Fatal("an empty native source set changed the existing output")
	}

	a, b := &server.Server{}, &server.Server{}
	native := []*server.Server{a, nil, a, b}
	h := NewHandlerWithNativeServers(nil, native, h3, h3)
	clear(native)
	got := readSample(t, scrape(h, http.MethodGet).Body.String())
	if len(got) != 6 || got["lquic_native_server_sources"] != "2" ||
		got["lquic_native_worker_queue_drops_total"] != "0" || got["lquic_http3_connections"] != "0" {
		t.Fatalf("unexpected sources %v", got)
	}
}

// Hold one worker in a TLS callback while replaying its loopback Initial.
// This exercises the public server counter without changing the packet path.
func TestNativeWorkerQueueDrops(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	entered := make(chan struct{}, 1)
	s, err := server.New(server.Config{
		Addr: "127.0.0.1:0", MaxConnections: 1, PacketWorkers: 2,
		TLSConfig: &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			select {
			case entered <- struct{}{}:
			case <-ctx.Done():
			}
			<-ctx.Done()
			return nil, ctx.Err()
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	h := NewHandlerWithNativeServers(nil, []*server.Server{s, s})
	read := func() uint64 {
		t.Helper()
		before := s.WorkerQueueDrops()
		body := scrape(h, http.MethodGet).Body.String()
		if strings.Contains(body, "127.0.0.1") || strings.Contains(body, "server00") || strings.Contains(body, "private") {
			t.Fatal("exposed endpoint, connection ID or request data")
		}
		got := readSample(t, body)
		drops, err := strconv.ParseUint(got["lquic_native_worker_queue_drops_total"], 10, 64)
		if err != nil || len(got) != 2 || drops < before || drops > s.WorkerQueueDrops() {
			t.Fatalf("inconsistent worker sample %v", got)
		}
		return drops
	}
	if read() != 0 {
		t.Fatal("drops before Start")
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	sock, err := net.DialUDP("udp4", nil, s.Addr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	c, err := lquic.NewConnection(lquic.ConnConfig{
		Role: lquic.ClientRole, LocalConnID: []byte("client00"), PeerConnID: []byte("server00"),
		TLSConfig: &tls.Config{ServerName: "localhost", NextProtos: []string{"lquic"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(nil)
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	initial := c.DrainDatagrams()
	send := func() {
		t.Helper()
		for _, packet := range initial {
			if _, err := sock.Write(packet); err != nil {
				t.Fatal(err)
			}
		}
	}
	send()
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("worker did not start handshake")
	}
	for range 64 {
		for range 16 {
			send()
		}
		if read() > 0 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if read() == 0 {
		t.Fatal("worker queue did not fill")
	}
	cancel()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if read() == 0 {
		t.Fatal("closed server lost its lifetime count")
	}
}
