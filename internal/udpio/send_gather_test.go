//go:build darwin || linux

package udpio

import (
	"bytes"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Without UDP_SEGMENT, the iovecs make up a single datagram. This checks
// both the ordering of the views and the variable-length final slice on
// platforms that have sendmmsg or sendmsg_x, even without UDP GSO.
func TestGatherOneMessage(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	tx, err := net.DialUDP("udp4", nil, rx.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	s := New(tx)
	packets := make([][]byte, 64)
	for i := range packets {
		packets[i] = bytes.Repeat([]byte{byte(i + 1)}, 32)
	}
	packets[63] = packets[63][:3]
	v := vectors.Get().(*sendVector)
	defer func() { clear(v.iov[:]); vectors.Put(v) }()
	v.gather(unix.Msghdr{}, packets)
	if v.count != 1 || int(v.headers[0].Iovlen) != len(packets) {
		t.Fatalf("message count %d iov count %d", v.count, v.headers[0].Iovlen)
	}
	for i := range packets {
		if v.iov[i].Base != &packets[i][0] || int(v.iov[i].Len) != len(packets[i]) {
			t.Fatalf("missing packet %d view", i)
		}
	}
	if err := s.raw.Control(v.try); err != nil {
		t.Fatal(err)
	}
	if v.errno != 0 || v.done != 1 {
		t.Fatalf("sent=%d err=%v", v.done, v.errno)
	}
	var payload [2048]byte
	n, _, err := rx.ReadFromUDP(payload[:])
	if err != nil || !bytes.Equal(payload[:n], bytes.Join(packets, nil)) {
		t.Fatalf("gathered packet len=%d err=%v", n, err)
	}
}

func TestSendGSOAsOneMessage(t *testing.T) {
	rx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer rx.Close()
	tx, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Close()
	s := New(tx)
	if !s.CanGSO() {
		t.Skip("UDP segmentation not supported")
	}
	if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	packets := make([][]byte, 23)
	for i := range packets {
		packets[i] = bytes.Repeat([]byte{byte(i + 1)}, 1200)
	}
	packets[21] = packets[21][:123]
	for _, try := range []bool{true, false} {
		n, err := s.writeVector(packets, rx.LocalAddr().(*net.UDPAddr), 2, try)
		if err != nil || n != 22 {
			t.Fatalf("sent=%d err=%v", n, err)
		}
		var buf [1500]byte
		for i, want := range packets[:n] {
			k, _, err := rx.ReadFromUDP(buf[:])
			if err != nil || !bytes.Equal(buf[:k], want) {
				t.Fatalf("packet %d len=%d err=%v", i, k, err)
			}
		}
	}
}
