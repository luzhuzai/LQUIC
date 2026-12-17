//go:build darwin || linux || freebsd

package udpio

import (
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// Inject one EAGAIN after a successful send without relying on the host's
// queue size, pacing, or availability of an unresponsive network route.
type blockedSocket struct {
	syscall.RawConn
	at int
}

func (s *blockedSocket) Control(write func(uintptr)) error {
	s.at--
	if s.at == 0 {
		return syscall.EAGAIN
	}
	return s.RawConn.Control(write)
}

func TestWriteBatchReportsCommittedPrefix(t *testing.T) {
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
	s := New(tx)
	s.gso.Store(false)
	s.noVector.Store(true)
	s.raw = &blockedSocket{RawConn: s.raw, at: 2}
	packets := [][]byte{{1}, {2}, {3}}
	seen := 0
	sent := func(i, j int) {
		if i != seen || j != i+1 {
			t.Fatalf("unexpected range [%d, %d), previously %d", i, j, seen)
		}
		seen = j
	}
	done, err := s.WriteBatchObserved(packets, nil, 2, true, sent)
	if done != 1 || seen != 1 || !errors.Is(err, syscall.EAGAIN) {
		t.Fatalf("done=%d seen=%d err=%v", done, seen, err)
	}
	n, err := s.WriteBatchObserved(packets[done:], nil, 2, false, func(i, j int) { sent(done+i, done+j) })
	if n != 2 || seen != 3 || err != nil {
		t.Fatalf("done=%d seen=%d err=%v", n, seen, err)
	}
	if err := rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, p := range packets {
		var b [8]byte
		if n, _, err := rx.ReadFromUDP(b[:]); n != 1 || b[0] != p[0] || err != nil {
			t.Fatal(n, b, err)
		}
	}
}
