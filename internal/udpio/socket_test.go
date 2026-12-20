package udpio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

func TestLoopbackECNAndBatchBoundaries(t *testing.T) {
	for _, tc := range []struct{ network, ip string }{{"udp4", "127.0.0.1"}, {"udp6", "::1"}, {"udp", "127.0.0.1"}} {
		t.Run(tc.network, func(t *testing.T) {
			listen := &net.UDPAddr{IP: net.ParseIP(tc.ip)}
			if tc.network == "udp" {
				listen.IP = nil
			}
			server, err := net.ListenUDP(tc.network, listen)
			if err != nil {
				if tc.network == "udp6" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer server.Close()
			target := &net.UDPAddr{IP: net.ParseIP(tc.ip), Port: server.LocalAddr().(*net.UDPAddr).Port}
			client, err := net.DialUDP(tc.network, nil, target)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			rx, tx := New(server), New(client)
			for _, s := range []*Socket{rx, tx} {
				if err := s.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
			}
			if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
				if !rx.CanECN() || !tx.CanECN() {
					t.Fatal("no ECN support on loopback")
				}
			}
			checkOffload := func() {
				t.Helper()
				if runtime.GOOS == "linux" && tc.network == "udp4" && os.Getenv("LQUIC_REQUIRE_GSO") == "1" {
					if !tx.CanGSO() || !rx.CanGRO() {
						t.Fatalf("requested Linux offload unavailable: GSO=%v GRO=%v", tx.CanGSO(), rx.CanGRO())
					}
				}
			}
			checkOffload()
			packets := [][]byte{bytes.Repeat([]byte{1}, 1200), bytes.Repeat([]byte{2}, 1200), []byte("short"), bytes.Repeat([]byte{3}, 1300)}
			n, err := tx.WriteBatch(packets, nil, 2)
			if err != nil || n != len(packets) {
				t.Fatalf("sent %d: %v", n, err)
			}
			checkOffload()
			buf := make([]byte, 65535)
			var remote *net.UDPAddr
			for i, want := range packets {
				n, addr, mark, err := rx.ReadFromUDP(buf)
				if err != nil || !bytes.Equal(want, buf[:n]) {
					t.Fatalf("packet %d, len %d: %v", i, n, err)
				}
				if tx.CanECN() && rx.CanECN() && mark != 2 {
					t.Fatalf("packet %d lost ECT(0): %d", i, mark)
				}
				remote = addr
			}
			for _, mark := range []uint8{1, 0, 2, 3} {
				_, err = rx.WriteToUDP([]byte("reply"), remote, mark)
				if err != nil {
					t.Fatal(err)
				}
				n, _, got, err := tx.ReadFromUDP(buf)
				if err != nil || string(buf[:n]) != "reply" {
					t.Fatal(n, err)
				}
				if mark == 3 || !rx.CanECN() || !tx.CanECN() {
					mark = 0
				}
				if got != mark {
					t.Fatalf("received mark %d, want %d", got, mark)
				}
			}
			if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
				if !rx.CanECN() || !tx.CanECN() {
					t.Fatal("ECN disabled after send")
				}
			}
		})
	}
}

func TestPendingSegmentsPreserveECNAndShortTail(t *testing.T) {
	s := Socket{pending: []byte("abcdefghi"), segment: 4, pendingMark: 3, pendingAddr: &net.UDPAddr{Port: 1234}}
	if _, _, _, err := s.ReadFromUDP(make([]byte, 2)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	for _, want := range []string{"efgh", "i"} {
		buf := make([]byte, 4)
		n, addr, mark, err := s.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != want || mark != 3 || addr.Port != 1234 {
			t.Fatal(n, addr, mark, err)
		}
	}
}

func TestBatchConstraints(t *testing.T) {
	seg := make([]byte, 1200)
	packets := make([][]byte, 70)
	for i := range packets {
		packets[i] = seg
	}
	if n, size := batchSize(packets); n != 54 || size != 64800 {
		t.Fatal(n, size)
	}
	for i := range packets {
		packets[i] = seg[:1]
	}
	if n, size := batchSize(packets); n != 64 || size != 64 {
		t.Fatal(n, size)
	}
	if n, size := batchSize([][]byte{seg, seg, seg[:1], seg}); n != 3 || size != 2401 {
		t.Fatal(n, size)
	}
	if n, size := batchSize([][]byte{seg[:1], seg}); n != 1 || size != 1 {
		t.Fatal(n, size)
	}
	if n, size := batchSize([][]byte{nil, seg}); n != 0 || size != 0 {
		t.Fatal(n, size)
	}
}

func TestQueuedDatagramsPreserveContents(t *testing.T) {
	for _, size := range []int{0, 256, 257, 1200, 1452, 1536, 1537, 2048, 2049, 4096, 4097, 65535} {
		scratch := bytes.Repeat([]byte{7}, size)
		b := CopyDatagram(scratch)
		clear(scratch)
		if !bytes.Equal(b, bytes.Repeat([]byte{7}, size)) {
			t.Fatal("reader alias", size)
		}
		for _, limit := range []int{256, 1536, 2048, 4096} {
			if size <= limit {
				if cap(b) != limit {
					t.Fatalf("%d-byte payload uses %d bytes of queue storage, want %d", size, cap(b), limit)
				}
				break
			}
		}
		ReleaseDatagram(b)
	}
}

func TestVectorAndOrdinaryReplies(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	tx := NewWithBuffers(server, 256<<10, 128<<10)
	if tx.Buffers.ReadRequested != 256<<10 || tx.Buffers.WriteRequested != 128<<10 {
		t.Fatal(tx.Buffers)
	}
	if tx.Buffers.QueryError == "" && (tx.Buffers.ReadActual <= 0 || tx.Buffers.WriteActual <= 0) {
		t.Fatal(tx.Buffers)
	}
	client, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	rx := New(client)
	if err := rx.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packets [][]byte
	for i := range 35 {
		packets = append(packets, bytes.Repeat([]byte{byte(i)}, 100+i))
	}
	for _, ordinary := range []bool{false, true} {
		tx.noVector.Store(ordinary)
		if n, err := tx.WriteBatch(packets, client.LocalAddr().(*net.UDPAddr), 2); err != nil || n != len(packets) {
			t.Fatal(n, err)
		}
		var buf [1500]byte
		for _, p := range packets {
			n, _, mark, err := rx.ReadFromUDP(buf[:])
			if err != nil || !bytes.Equal(p, buf[:n]) || tx.CanECN() && rx.CanECN() && mark != 2 {
				t.Fatal(n, mark, err)
			}
		}
	}
}

func TestReadDatagramOwnership(t *testing.T) {
	for _, family := range []string{"udp4", "udp6"} {
		t.Run(family, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if family == "udp6" {
				ip = net.IPv6loopback
			}
			conn, err := net.ListenUDP(family, &net.UDPAddr{IP: ip})
			if err != nil {
				if family == "udp6" {
					t.Skip(err)
				}
				t.Fatal(err)
			}
			defer conn.Close()
			s := New(conn)
			peer, err := net.DialUDP(family, nil, conn.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			if err = s.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			var saved [][]byte
			sizes := []int{0, 1200, 2048, 2049, 8192}
			for i, n := range sizes {
				payload := bytes.Repeat([]byte{byte(i)}, n)
				if _, err = peer.Write(payload); err != nil {
					t.Fatal(err)
				}
				b, addr, _, e := s.ReadDatagram()
				if e != nil || len(b) != n || addr.String() != peer.LocalAddr().String() {
					t.Fatalf("size %d: %v %v", len(b), addr, e)
				}
				saved = append(saved, b)
			}
			for i, b := range saved {
				if !bytes.Equal(b, bytes.Repeat([]byte{byte(i)}, sizes[i])) {
					t.Fatal("later read changed packet", i)
				}
				ReleaseDatagram(b)
			}
		})
	}
}

func TestGROShortReadBufferReuse(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	s := New(listener)
	s.gro = true // exercise GRO-sized storage even on hosts without kernel GRO
	if err := s.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var first *byte
	for i, body := range []string{"a", "too large", "b"} {
		if _, err := client.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
		dst := make([]byte, 1)
		n, _, _, err := s.ReadFromUDP(dst)
		if len(body) > len(dst) {
			if !errors.Is(err, io.ErrShortBuffer) {
				t.Fatalf("expected short buffer, got %v", err)
			}
		} else if err != nil || n != len(body) || string(dst) != body {
			t.Fatalf("read %q n=%d err=%v", dst, n, err)
		}
		if i == 0 {
			first = &s.scratch[0]
		} else if &s.scratch[0] != first {
			t.Fatal("receive scratch replaced")
		}
	}
}

// BenchmarkSmallDatagram writes and drains a single datagram per iteration.
// This measures the socket paths, independently of HTTP/3 release benchmarks.
func BenchmarkSmallDatagram(b *testing.B) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		b.Fatal(err)
	}
	defer rx.Close()
	tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		b.Fatal(err)
	}
	defer tx.Close()
	s := New(tx)
	for _, tc := range []struct {
		name string
		try  bool
	}{{"blocking", false}, {"direct", true}} {
		b.Run(tc.name, func(b *testing.B) {
			if tc.try && !s.CanTryWrite(nil) {
				b.Skip("direct UDP sends unavailable")
			}
			packets := [][]byte{make([]byte, 128)}
			var data [128]byte
			b.ReportAllocs()
			for b.Loop() {
				if n, err := s.WriteBatchObserved(packets, nil, 2, tc.try, nil); n != 1 || err != nil {
					b.Fatalf("write %d %v", n, err)
				}
				if n, _, err := rx.ReadFromUDPAddrPort(data[:]); n != len(data) || err != nil {
					b.Fatalf("read %d %v", n, err)
				}
			}
		})
	}
}

// A worker must never enter a blocking net.UDPConn write when it owns
// the shutdown mutex. The asynchronous writer takes over the whole batch.
func TestTryWriteDefersBlockingFallback(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	s := New(listener)
	packets := [][]byte{{1}, {2}}
	for _, tc := range []struct {
		name string
		raw  bool
		addr *net.UDPAddr
	}{
		{"scoped IPv6", true, &net.UDPAddr{IP: net.IPv6loopback, Port: 12345, Zone: "lo"}},
		{"no direct writer", false, listener.LocalAddr().(*net.UDPAddr)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !tc.raw {
				s.raw = nil
			}
			for _, mark := range []uint8{0, 2} {
				n, err := s.WriteBatchObserved(packets, tc.addr, mark, true, func(int, int) { t.Error("delivery reported before queue transfer") })
				if n != 0 || !errors.Is(err, syscall.EAGAIN) {
					t.Fatalf("nonblocking fallback returned %d, %v", n, err)
				}
			}
		})
	}
}
