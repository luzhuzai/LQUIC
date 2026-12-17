package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/multipath"
)

func TestPacketWorkerRouting(t *testing.T) {
	for _, n := range []int{-1, 1025} {
		if _, err := New(Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{}, PacketWorkers: n}); !errors.Is(err, lquic.ErrInvalidConfig) {
			t.Fatalf("accepted worker count %d: %v", n, err)
		}
	}
	s := routeTestServer(t)
	s.config.PacketWorkers = 4
	s.initWorkers()
	for i := range s.workers {
		defer s.workers[i].scheduler.Stop()
	}
	initial := append([]byte{0xc0, 0, 0, 0, 1, 8}, []byte("initial0")...)
	w := s.workerFor(initial)
	if w != s.workerFor(initial) {
		t.Fatal("unregistered Initial changed workers")
	}
	p := addTestPeer(s, "server00", "initial0", "rotated1", "prefer01")
	p.worker = w
	for _, cid := range p.aliases {
		for _, header := range [][]byte{{0x40}, {0xe0, 0, 0, 0, 1, 8}} {
			if s.workerFor(append(header, cid...)) != w {
				t.Fatalf("worker changed for CID %s", cid)
			}
		}
	}
	token := []byte("0123456789abcdef")
	p.indexPeerToken(token, true)
	if s.workerFor(append([]byte("@random00"), token...)) != w {
		t.Fatal("unknown-CID reset did not follow its token")
	}
	for i := range initial {
		s.workerFor(initial[:i])
	}
	s.removeConnection(p)
}

func workerServer(t *testing.T, config Config) *Server {
	t.Helper()
	fixture := httptest.NewTLSServer(nil)
	fixture.Close()
	config.Addr = "127.0.0.1:0"
	config.PacketWorkers = 2
	if config.TLSConfig == nil {
		config.TLSConfig = &tls.Config{}
	}
	config.TLSConfig.Certificates = fixture.TLS.Certificates
	s, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = s.Close()
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
			t.Error("packet loops did not stop")
		}
	})
	return s
}

func TestPacketWorkersParallelHandshakes(t *testing.T) {
	// Block one real TLS handshake on each worker. The second must start
	// before the first returns, all on one UDP listener.
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	inspect := func(*tls.ClientHelloInfo) (*tls.Config, error) {
		entered <- struct{}{}
		<-release
		return nil, nil
	}
	s := workerServer(t, Config{TLSConfig: &tls.Config{GetConfigForClient: inspect}})
	defer close(release)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for i := range s.workers {
		var cid []byte
		for j := 0; j < 1024; j++ {
			cid = []byte(fmt.Sprintf("id%06d", j))
			if s.workerFor(append([]byte{0xc0, 0, 0, 0, 1, 8}, cid...)) == &s.workers[i] {
				break
			}
		}
		sock, err := net.DialUDP("udp4", nil, s.Addr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer sock.Close()
		c, err := lquic.NewConnection(lquic.ConnConfig{
			Role: lquic.ClientRole, LocalConnID: []byte("client00"), PeerConnID: cid,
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
		select {
		case <-entered:
		case <-ctx.Done():
			t.Fatalf("worker %d blocked behind another handshake", i)
		}
	}
}

func TestPacketWorkersMigrationAndShutdown(t *testing.T) {
	s := workerServer(t, Config{RequireAddressValidation: true, PreferredIPv4: "127.0.0.1:0"})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	var exchanges sync.WaitGroup
	for i := range 8 {
		cl, err := client.New(client.Config{
			RemoteAddr: s.Addr().String(),
			TLSConfig:  &tls.Config{InsecureSkipVerify: true}, // test fixture
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = cl.Close() })
		if err = cl.ConnectContext(ctx); err != nil {
			t.Fatal(err)
		}
		local, err := cl.Conn()
		if err != nil {
			t.Fatal(err)
		}
		peer, err := s.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		exchanges.Go(func() {
			if err := cl.MigrateToPreferredAddress(ctx); err != nil {
				t.Error(err)
				return
			}
			payload := bytes.Repeat([]byte{byte(i), 3, 2, 1}, 8192)
			if err := workerTransfer(ctx, local, peer, payload); err != nil {
				t.Errorf("client to server: %v", err)
				return
			}
			if err := workerTransfer(ctx, peer, local, payload); err != nil {
				t.Errorf("server to client: %v", err)
			}
		})
	}
	exchanges.Wait()
	if err := s.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.done:
	case <-ctx.Done():
		t.Fatal("workers failed to stop")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active)+len(s.routes)+len(s.resetRoutes) != 0 {
		t.Fatal("shutdown left connection state behind")
	}
}

func workerTransfer(ctx context.Context, from, to *lquic.Conn, payload []byte) error {
	deadline, _ := ctx.Deadline()
	tx, err := from.OpenUniStreamSync(ctx)
	if err != nil {
		return err
	}
	_ = tx.SetWriteDeadline(deadline)
	if _, err = tx.Write(payload); err != nil {
		return err
	}
	if err = tx.Close(); err != nil {
		return err
	}
	rx, err := to.AcceptUniStream(ctx)
	if err != nil {
		return err
	}
	_ = rx.SetReadDeadline(deadline)
	data, err := io.ReadAll(rx)
	if err != nil {
		return err
	}
	if !bytes.Equal(data, payload) {
		return errors.New("stream payload mismatch")
	}
	return nil
}

func TestPacketWorkersSocketFailure(t *testing.T) {
	s := workerServer(t, Config{})
	if err := s.udp.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		t.Fatal("packet workers did not stop after a read error")
	}
}

func TestPacketWorkerQueueIsolation(t *testing.T) {
	s := routeTestServer(t)
	s.config.PacketWorkers = 2
	s.initWorkers()
	for i := range s.workers {
		defer s.workers[i].scheduler.Stop()
	}
	busy, idle := &s.workers[0], &s.workers[1]
	addTestPeer(s, "server00").worker = busy
	addTestPeer(s, "server01").worker = idle
	for i := range cap(busy.input) {
		s.dispatch(udpInput{buffer: append([]byte("@server00"), byte(i))})
	}
	if s.WorkerQueueDrops() != 0 {
		t.Fatal("dropped before the queue was full")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 3 {
			s.dispatch(udpInput{buffer: []byte("@server00")})
		}
		s.dispatch(udpInput{buffer: []byte("@server01")})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("one saturated worker blocked the reader")
	}
	if s.WorkerQueueDrops() != 3 || len(idle.input) != 1 || string((<-idle.input).buffer) != "@server01" {
		t.Fatal("unexpected drops or cross-worker delivery")
	}
	for i := range cap(busy.input) {
		if len(busy.input) == 0 || (<-busy.input).buffer[9] != byte(i) {
			t.Fatalf("retained packets reordered at index %d", i)
		}
	}
}

func TestPacketWorkersMultipathTimers(t *testing.T) {
	q := &lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 2}, KeepAlivePeriod: 35 * time.Millisecond}
	s := workerServer(t, Config{QUICConfig: q})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{
		RemoteAddr: s.Addr().String(),
		TLSConfig:  &tls.Config{InsecureSkipVerify: true}, // test fixture
		QUICConfig: &lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 2}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	local, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := s.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = cl.AddPath(ctx, nil); err != nil {
		t.Fatal(err)
	}
	wait := func(ready func() bool) {
		t.Helper()
		for !ready() {
			select {
			case <-ctx.Done():
				t.Fatalf("timeout waiting for multipath: %v %v", peer.Err(), peer.Paths())
			case <-time.After(3 * time.Millisecond):
			}
		}
	}
	wait(func() bool { paths := peer.Paths(); return len(paths) > 1 && paths[1].State == multipath.PathValidated })
	if err = local.ClosePath(0, 0); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return peer.Paths()[0].State == multipath.PathAbandoned })
	probes := peer.Stats().KeepAliveProbes
	wait(func() bool { return peer.Stats().KeepAliveProbes >= probes+2 })
	if err = workerTransfer(ctx, peer, local, []byte("from the surviving path")); err != nil {
		t.Fatal(err)
	}
}

func TestShutdownObservesCancellationWhileWriterBusy(t *testing.T) {
	s := workerServer(t, Config{})
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{
		RemoteAddr: s.Addr().String(),
		TLSConfig:  &tls.Config{InsecureSkipVerify: true}, // test fixture
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := s.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	var worker *packetWorker
	for _, entry := range s.active {
		if entry.conn == conn {
			worker = entry.worker
		}
	}
	s.mu.Unlock()
	if worker == nil {
		t.Fatal("connection has no worker")
	}
	// Model backpressure from a full batch queue while draining peers.
	worker.sendMu.Lock()
	defer worker.sendMu.Unlock()
	shutdown, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- s.Shutdown(shutdown) }()
	select {
	case <-conn.Done():
		stop()
	case <-ctx.Done():
		t.Fatal("shutdown didn't start")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("shutdown waited on busy writer despite cancellation")
	}
}

func TestPacketWorkerInputBounds(t *testing.T) {
	if got := workerInputCapacity(10000, 1); got != 64 {
		t.Fatalf("single worker buffer changed: %d", got)
	}
	for n := 2; n <= 1024; n++ {
		slots := workerInputCapacity(int(^uint(0)>>1), n)
		if slots <= 0 || slots > maxWorkerSlots || n*slots > maxServerSlots {
			t.Fatalf("%d workers with %d slots each", n, slots)
		}
	}
}

func TestPacketWorkerBurst(t *testing.T) {
	s := routeTestServer(t)
	s.config.MaxConnections = 10000
	s.config.PacketWorkers = 4
	s.initWorkers()
	for i := range s.workers {
		defer s.workers[i].scheduler.Stop()
	}
	w := &s.workers[0]
	addTestPeer(s, "server00").worker = w
	// A synchronized burst with 20% skew can arrive before this worker runs.
	const size = 3000
	for i := range size {
		s.dispatch(udpInput{buffer: append([]byte("@server00"), byte(i>>8), byte(i))})
	}
	if s.WorkerQueueDrops() != 0 || len(w.input) != size {
		t.Fatalf("dropped %d, queued %d", s.WorkerQueueDrops(), len(w.input))
	}
	for i := range size {
		in := <-w.input
		if got := int(in.buffer[9])<<8 | int(in.buffer[10]); got != i {
			t.Fatalf("packet %d arrived at %d", got, i)
		}
		w.release(in)
	}
}

func TestPacketWorkerByteBudgetAndShutdown(t *testing.T) {
	s := routeTestServer(t)
	s.config.MaxConnections = 1
	s.config.PacketWorkers = 4
	s.initWorkers()
	busy, other := &s.workers[0], &s.workers[1]
	addTestPeer(s, "server00").worker = busy
	addTestPeer(s, "server01").worker = other
	const capacity = 65536
	send := func(cid string) {
		buf := make([]byte, len(cid), capacity)
		copy(buf, cid)
		s.dispatch(udpInput{buffer: buf})
	}
	n := int(busy.extraLimit / (capacity - smallDatagram))
	for range n + 1 {
		send("@server00")
	}
	s.dispatch(udpInput{buffer: []byte("@server00")})
	send("@server01")
	if n == 0 || s.WorkerQueueDrops() != 1 || len(busy.input) != n+1 || len(other.input) != 1 {
		t.Fatalf("drops=%d busy=%d other=%d", s.WorkerQueueDrops(), len(busy.input), len(other.input))
	}
	// Ordinary dequeue restores room for another large datagram.
	busy.release(<-busy.input)
	send("@server00")
	if s.WorkerQueueDrops() != 1 {
		t.Fatal("dequeue did not release byte budget")
	}
	// A packet rejected by a full channel must roll back its reservation.
	for len(other.input) < cap(other.input) {
		s.dispatch(udpInput{buffer: []byte("@server01")})
	}
	used := other.extraBytes.Load()
	send("@server01")
	if s.WorkerQueueDrops() != 2 || other.extraBytes.Load() != used {
		t.Fatal("full channel retained a reservation")
	}
	// Stopping before any worker runs must release every queued buffer.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.packetLoop(ctx)
	for i := range s.workers {
		w := &s.workers[i]
		if len(w.input) != 0 || w.extraBytes.Load() != 0 {
			t.Fatalf("worker %d retained input or byte budget", i)
		}
	}
}
