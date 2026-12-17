package http3

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/server"
)

// The relay only inspects the invariant header form and UDP datagram
// length. Count large short-header packets independently in each direction
// so ACK timing and the TLS handshake cannot consume the fault schedule.
type lossDirection struct {
	large, dropped, reordered, duplicated int
	held                                  []byte
}

func (d *lossDirection) forward(socket *net.UDPConn, dst netip.AddrPort, packet []byte, armed bool) error {
	send := func(p []byte) error {
		_, err := socket.WriteToUDPAddrPort(p, dst)
		return err
	}
	if armed && len(packet) > 800 && packet[0]&0x80 == 0 {
		d.large++
		switch d.large {
		case 3, 14, 27:
			d.dropped++
			return nil
		case 6, 18:
			d.held = bytes.Clone(packet)
			return nil
		case 10, 23:
			if err := send(packet); err != nil {
				return err
			}
			d.duplicated++
		}
	}
	if err := send(packet); err != nil {
		return err
	}
	if d.held != nil {
		if err := send(d.held); err != nil {
			return err
		}
		d.held = nil
		d.reordered++
	}
	return nil
}

func lossRelay(t *testing.T, serverAddr netip.AddrPort) (string, func()) {
	t.Helper()
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	var armed atomic.Bool
	var upload, download lossDirection
	done := make(chan error, 1)
	go func() {
		var source netip.AddrPort
		buf := make([]byte, 65535)
		for {
			n, from, err := socket.ReadFromUDPAddrPort(buf)
			if err != nil {
				done <- err
				return
			}
			if from == serverAddr {
				err = download.forward(socket, source, buf[:n], armed.Load())
			} else {
				if source.IsValid() && source != from {
					done <- fmt.Errorf("client changed UDP address from %v to %v", source, from)
					return
				}
				source = from
				err = upload.forward(socket, serverAddr, buf[:n], armed.Load())
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	t.Cleanup(func() {
		_ = socket.Close()
		select {
		case err := <-done:
			if err != nil && !errors.Is(err, net.ErrClosed) {
				t.Errorf("relay: %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Error("relay did not exit")
			return
		}
		if armed.Load() {
			for name, dir := range map[string]*lossDirection{"upload": &upload, "download": &download} {
				if dir.dropped != 3 || dir.reordered != 2 || dir.duplicated != 2 || dir.held != nil {
					t.Errorf("%s incomplete fault schedule: dropped=%d reordered=%d duplicated=%d", name, dir.dropped, dir.reordered, dir.duplicated)
				}
			}
		}
	})
	return "https://" + socket.LocalAddr().String(), func() { armed.Store(true) }
}

func TestHTTP3UDPLoss(t *testing.T) {
	for _, version := range []struct {
		name string
		id   uint32
	}{{"v1", lquic.QUICVersion1}, {"v2", lquic.QUICVersion2}} {
		t.Run(version.name, func(t *testing.T) { testHTTP3UDPLoss(t, version.id) })
	}
}

func testHTTP3UDPLoss(t *testing.T, version uint32) {
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cfg := &lquic.QUICConfig{InitialMaxStreamDataBidiLocal: 16 << 10, InitialMaxStreamDataBidiRemote: 16 << 10}
	if err := lquic.ConfigureVersions(cfg, version); err != nil {
		t.Fatal(err)
	}
	identity := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(identity.Certificate())
	tlsConfig := ConfigureTLSConfig(&tls.Config{Certificates: identity.TLS.Certificates})
	identity.Close()
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: tlsConfig, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	base, arm := lossRelay(t, ep.Addr().(*net.UDPAddr).AddrPort())
	const streams = 4
	common := strings.Repeat("shared-QPACK-value-", 32)
	var entered atomic.Int32
	release := make(chan struct{})
	srv := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/warmup" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		id := r.Header.Get("X-ID")
		// The shared field alone would exceed this byte count even with
		// the shortest Huffman codes. A dynamic reference must be in use.
		if id == "" || r.URL.Path != "/"+id || r.Header.Get("X-Shared") != common ||
			r.Body.(*messageBody).stream.ReceiveOffset() >= uint64(len(common)/2) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// Hold each request until concurrent handlers are actually active.
		if entered.Add(1) == streams {
			close(release)
		}
		select {
		case <-release:
		case <-ctx.Done():
			return
		}
		w.Header().Set("X-ID", id)
		w.Header().Set("X-Shared", common)
		w.Header().Set("Trailer", "X-Final")
		if _, err := io.Copy(w, r.Body); err == nil && r.Trailer.Get("X-Upload") == id {
			w.Header().Set("X-Final", id)
		}
	}), tlsConfig, cfg)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = srv.Serve(ep) }()
	defer func() {
		_ = srv.Close()
		select {
		case <-stopped:
		case <-time.After(2 * time.Second):
			t.Error("HTTP/3 server did not stop")
		}
	}()
	tr := NewTransport(&tls.Config{RootCAs: roots}, cfg)
	defer tr.Close()
	// Finish a full exchange and wait for both sets of SETTINGS before
	// arming the relay. No fault can affect connection establishment.
	warm, _ := http.NewRequestWithContext(ctx, "GET", base+"/warmup", nil)
	resp, err := tr.RoundTrip(warm)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusNoContent {
		t.Fatalf("warmup: status %d err=%v", resp.StatusCode, err)
	}
	cc, err := tr.acquire(warm)
	if err != nil {
		t.Fatal(err)
	}
	defer tr.release(cc)
	clientPeer := cc.peer
	if resp.Body.(*messageBody).peer != clientPeer {
		t.Fatal("warmup connection changed")
	}
	srv.mu.Lock()
	var serverPeer *peerControlState
	for p := range srv.peers {
		serverPeer = p
	}
	srv.mu.Unlock()
	if serverPeer == nil {
		t.Fatal("missing server peer")
	}
	select {
	case <-serverPeer.ready:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	for _, p := range []*peerControlState{clientPeer, serverPeer} {
		if p.conn.Version() != version || p.getSetting(settingQPACKMaxTableCapacity) == 0 || p.getSetting(settingQPACKBlockedStreams) == 0 {
			t.Fatal("unexpected QUIC version or disabled QPACK")
		}
	}
	arm()
	result := make(chan error, streams)
	for i := range streams {
		go func() { result <- lossExchange(ctx, tr, clientPeer, base, fmt.Sprintf("stream-%d", i), common) }()
	}
	for range streams {
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("HTTP/3 exchange: %v (client=%v server=%v)", err, clientPeer.conn.Err(), serverPeer.conn.Err())
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	if stats := srv.Stats(); stats.AdmittedRequests != streams+1 || stats.PeakRequests < streams || stats.Connections != 1 {
		t.Fatalf("expected multiplexed requests: %+v", stats)
	}
	for name, peer := range map[string]*peerControlState{"client": clientPeer, "server": serverPeer} {
		stats := peer.conn.Stats()
		if stats.State != lquic.StateEstablished || stats.LostPackets == 0 {
			t.Fatalf("%s transport after recovery: %+v", name, stats)
		}
	}
}

func lossExchange(ctx context.Context, tr *Transport, peer *peerControlState, base, id, common string) error {
	payload := make([]byte, 0, 32<<10)
	for i := range 2048 {
		payload = append(payload, id...)
		payload = binary.BigEndian.AppendUint64(payload, uint64(i))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/"+id, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("X-ID", id)
	req.Header.Set("X-Shared", common)
	req.Trailer = http.Header{"X-Upload": {id}}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body := resp.Body.(*messageBody)
	if resp.StatusCode != 200 || body.peer != peer || body.stream.ReceiveOffset() >= uint64(len(common)/2) || resp.Header.Get("X-ID") != id ||
		resp.Header.Get("X-Shared") != common || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.NegotiatedProtocol != alpnH3 {
		return fmt.Errorf("%s: invalid headers or connection (status %d)", id, resp.StatusCode)
	}
	got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(payload)+1)))
	if err != nil || !bytes.Equal(got, payload) || resp.Trailer.Get("X-Final") != id {
		return fmt.Errorf("%s: length=%d trailer=%q err=%v", id, len(got), resp.Trailer.Get("X-Final"), err)
	}
	return nil
}
