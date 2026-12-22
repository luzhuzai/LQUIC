//go:build darwin || linux

package udpio

import (
	"bytes"
	"io"
	"net"
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func gsoTestPackets(sizes ...int) [][]byte {
	packets := make([][]byte, len(sizes))
	for i, n := range sizes {
		packets[i] = bytes.Repeat([]byte{byte(i + 1)}, n)
	}
	return packets
}

func TestGSOMessagePrefixes(t *testing.T) {
	// Four runs with different segment and final sizes, then one extra.
	packets := gsoTestPackets(1452, 1452, 203, 1404, 1404, 700, 4096, 4096, 17, 4096, 777, 1200, 990)
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}
	var v sendVector
	var s Socket
	n, total := batchSize(packets)
	v.gather(unix.Msghdr{}, packets[:n])
	v.sizes[0] = uint16(total)
	if got := v.extendGSO(&s, unix.Msghdr{}, addr, 2, packets, n); got != 11 || v.count != 4 {
		t.Fatalf("datagrams=%d messages=%d", got, v.count)
	}
	// Simulate the lengths returned by sendmmsg for each committed run.
	v.headers[0].dataLen = 2*1452 + 203
	v.headers[1].dataLen = 2*1404 + 700
	v.headers[2].dataLen = 2*4096 + 17
	v.headers[3].dataLen = 4096 + 777
	start := 0
	for i, end := range []int{3, 6, 9, 11} {
		h := &v.headers[i]
		if h.Iov != &v.iov[start] || int(h.Iovlen) != end-start {
			t.Fatalf("wrong views for message %d", i)
		}
		if i != 0 {
			mark, _ := parseControl(v.control[i][:h.Controllen])
			if h.Control != &v.control[i][0] || mark != 2 {
				t.Fatalf("wrong control for message %d", i)
			}
		}
		for j := start; j < end; j++ {
			if v.iov[j].Base != &packets[j][0] || int(v.iov[j].Len) != len(packets[j]) {
				t.Fatalf("wrong datagram %d", j)
			}
		}
		v.done = uintptr(i + 1)
		if got, err := v.gsoResult(); got != end || err != nil {
			t.Fatalf("prefix %d: got %d, %v", end, got, err)
		}
		h.dataLen--
		if got, err := v.gsoResult(); got != start || err != io.ErrShortWrite {
			t.Fatalf("short message %d: got %d, %v", i, got, err)
		}
		h.dataLen++
		start = end
	}
	for _, invalid := range []uintptr{0, v.count + 1} {
		v.done = invalid
		if got, err := v.gsoResult(); got != 0 || err != syscall.EIO {
			t.Fatalf("invalid completion %d: got %d, %v", v.done, got, err)
		}
	}
}

func TestGSORunBoundaries(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	var s Socket
	many := make([][]byte, 70)
	for i := range many {
		many[i] = []byte{1}
	}
	for _, tc := range []struct {
		name string
		tail [][]byte
		want int
	}{
		{"empty", gsoTestPackets(0, 800, 800), 2},
		{"oversize", gsoTestPackets(65508, 800, 800), 2},
		{"singleton", gsoTestPackets(800, 900, 900), 2},
		{"limit", many, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var v sendVector
			packets := append(gsoTestPackets(1452, 111), tc.tail...)
			v.gather(unix.Msghdr{}, packets[:2])
			if got := v.extendGSO(&s, unix.Msghdr{}, addr, 2, packets, 2); got != tc.want {
				t.Errorf("got %d want %d", got, tc.want)
			}
		})
	}
}

func TestSendGSORuns(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	addr := rx.LocalAddr().(*net.UDPAddr)
	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	s := New(tx)
	if !s.CanGSO() {
		if runtime.GOOS == "linux" && os.Getenv("LQUIC_REQUIRE_GSO") == "1" {
			t.Fatal("UDP segmentation required")
		}
		t.Skip("UDP segmentation unavailable")
	}
	if err := rx.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packets := gsoTestPackets(1452, 1452, 203, 1404, 1404, 700, 4096, 4096, 17, 4096, 777)
	for _, try := range []bool{true, false} {
		n, err := s.writeVector(packets, addr, 2, try)
		if n != len(packets) || err != nil {
			t.Fatalf("sent %d: %v", n, err)
		}
		var buf [4097]byte
		for i, want := range packets {
			n, _, err := rx.ReadFromUDP(buf[:])
			if err != nil || !bytes.Equal(buf[:n], want) {
				t.Fatalf("datagram %d length %d: %v", i, n, err)
			}
		}
	}
}
