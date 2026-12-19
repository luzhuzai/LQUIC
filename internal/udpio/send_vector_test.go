//go:build darwin || linux

package udpio

import (
	"bytes"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// Disable segmentation to exercise the independent-message path even on
// hosts with GSO. Send a second vector via the poller after the direct
// nonblocking write hits backpressure at a vector boundary.
func TestVectorSendRetainsUnsentTail(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := net.IPv4(127, 0, 0, 1)
			if network == "udp6" {
				ip = net.IPv6loopback
			}
			listen := func() *Socket {
				conn, err := net.ListenUDP(network, &net.UDPAddr{IP: ip})
				if err != nil {
					if network == "udp6" {
						t.Skip(err)
					}
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
					t.Fatal(err)
				}
				return New(conn)
			}
			rx, tx := listen(), listen()
			tx.gso.Store(false)
			tx.raw = &blockedSocket{RawConn: tx.raw, at: 2}
			addr := rx.LocalAddr().(*net.UDPAddr)
			width := len(sendVector{}.headers)
			packets := make([][]byte, width+3)
			for i := range packets {
				packets[i] = bytes.Repeat([]byte{byte(i + 1)}, 64+i)
			}
			seen := 0
			sent := func(i, j int) {
				if i != seen || j <= i || j > len(packets) {
					t.Fatalf("unexpected prefix [%d,%d), seen %d", i, j, seen)
				}
				seen = j
			}
			n, err := tx.WriteBatchObserved(packets, addr, 2, true, sent)
			if tx.noVector.Load() {
				t.Skip("kernel does not provide vector sends")
			}
			if !errors.Is(err, syscall.EAGAIN) || n != width || seen != width {
				t.Fatalf("prefix %d observed %d error %v", n, seen, err)
			}
			m, err := tx.WriteBatchObserved(packets[n:], addr, 2, false, func(i, j int) { sent(n+i, n+j) })
			if err != nil || n+m != len(packets) || seen != len(packets) {
				t.Fatalf("retry sent %d observed %d error %v", m, seen, err)
			}
			var buf [128]byte
			for i, want := range packets {
				n, _, mark, err := rx.ReadFromUDP(buf[:])
				if err != nil || !bytes.Equal(buf[:n], want) {
					t.Fatalf("packet %d mismatch, length %d error %v", i, n, err)
				}
				if tx.CanECN() && rx.CanECN() && mark != 2 {
					t.Fatalf("packet %d mark %d", i, mark)
				}
			}
		})
	}
}

func TestProbeSizeErrorPreservesSocketCapabilities(t *testing.T) {
	if unsupported(syscall.EMSGSIZE) || unsupported(&net.OpError{Op: "write", Net: "udp", Err: syscall.EMSGSIZE}) {
		t.Fatal("MTU error treated as an unsupported kernel feature")
	}
	if !unsupported(syscall.ENOPROTOOPT) {
		t.Fatal("unsupported socket option must fall back")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx := New(conn)
	addr := conn.LocalAddr().(*net.UDPAddr)
	// A 4 KiB MTU probe may fit in a vector yet exceed the route MTU.
	// Exercise the syscall result without requiring a privileged route.
	if n, err := tx.vectorResult(2, ^uintptr(0), syscall.EMSGSIZE); n != 0 || err != syscall.EMSGSIZE || tx.noVector.Load() {
		t.Fatalf("vector MTU error: n=%d err=%v disabled=%v", n, err, tx.noVector.Load())
	}
	ecn := tx.CanECN()
	gso := tx.CanGSO()
	for _, try := range []bool{false, true} {
		n, err := tx.WriteBatchObserved([][]byte{make([]byte, 65508), {1}}, addr, 2, try, nil)
		if n != 0 || !errors.Is(err, syscall.EMSGSIZE) {
			t.Fatalf("oversized send: n=%d %v", n, err)
		}
		if tx.CanECN() != ecn || tx.CanGSO() != gso || tx.noVector.Load() {
			t.Fatal("oversized first datagram disabled socket capabilities")
		}
	}
}
