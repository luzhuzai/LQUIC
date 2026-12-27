//go:build linux && (amd64 || arm64)

package udpio

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestTrySingleDatagram(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	rx0, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	defer rx0.Close()
	rx := New(rx0)
	if err := rx0.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, connected := range []bool{false, true} {
		addr := rx0.LocalAddr().(*net.UDPAddr)
		var conn *net.UDPConn
		if connected {
			conn, err = net.DialUDP("udp4", nil, addr)
			addr = nil
		} else {
			conn, err = net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		}
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		tx := New(conn)
		for _, size := range []int{0, 1230, 91, 4096, 10, 1307} {
			data := bytes.Repeat([]byte{byte(size)}, size)
			mark := uint8(0)
			if size%2 == 1 && tx.CanECN() && rx.CanECN() {
				mark = 2
			}
			if n, err := tx.trySend(data, addr, mark, 0); n != len(data) || err != nil {
				t.Fatalf("send %d: %d %v", size, n, err)
			}
			got := make([]byte, 5000)
			n, _, ecn, err := rx.ReadFromUDP(got)
			if err != nil || !bytes.Equal(got[:n], data) || ecn != mark {
				t.Fatalf("receive %d: n=%d mark=%d err=%v", size, n, ecn, err)
			}
		}
		if n, e := tx.trySend(make([]byte, 65508), addr, 0, 0); !errors.Is(e, syscall.EMSGSIZE) || n != 0 {
			t.Fatalf("oversize: %d %v", n, e)
		}
	}
	a := sendAttempt{data: []byte{1}, n: 234}
	if !a.trySingle(^uintptr(0)) || !errors.Is(a.err, syscall.EBADF) || a.n != 0 {
		t.Fatal(a.n, a.err)
	}
	a.data = nil
	if a.trySingle(^uintptr(0)) {
		t.Fatal("empty datagram must use original path")
	}
}

// Concurrent callbacks must not reuse a descriptor or control bytes
// while another producer is still sending on the same socket.
func TestConcurrentSingleDatagram(t *testing.T) {
	ip := net.IPv4(127, 0, 0, 1)
	open := func() *Socket {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		return New(c)
	}
	rx, tx := open(), open()
	dst := rx.LocalAddr().(*net.UDPAddr)
	if err := rx.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	const count = 16
	acked := make(chan error, count)
	var mark [count]uint8
	for i := range count {
		if tx.CanECN() && rx.CanECN() && i%2 == 1 {
			mark[i] = 2
		}
		go func() {
			_, err := tx.trySend(bytes.Repeat([]byte{byte(i)}, 128+i), dst, mark[i], 0)
			acked <- err
		}()
	}
	for range count {
		if err := <-acked; err != nil {
			t.Fatal(err)
		}
	}
	var seen [count]bool
	for range count {
		buf := make([]byte, 256)
		n, _, ecn, err := rx.ReadFromUDP(buf)
		i := int(buf[0])
		if err != nil || i >= count || seen[i] || n != 128+i || ecn != mark[i] || !bytes.Equal(buf[:n], bytes.Repeat([]byte{byte(i)}, n)) {
			t.Fatalf("packet %d n=%d ecn=%d err=%v", i, n, ecn, err)
		}
		seen[i] = true
	}
	if err := tx.Close(); err != nil {
		t.Fatal(err)
	}
	if n, err := tx.trySend([]byte{1}, dst, 0, 0); n != 0 || !errors.Is(err, net.ErrClosed) {
		t.Fatalf("closed n=%d err=%v", n, err)
	}
}
