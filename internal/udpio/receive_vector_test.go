//go:build darwin || linux

package udpio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestReceiveVectorStorage(t *testing.T) {
	shared := acquireVector()
	defer releaseVector(shared)
	parallel := acquireVector()
	defer releaseVector(parallel)
	if len(shared.data) != readBatch || &shared.data[0] != &batchStorage[0] {
		t.Fatal("expected one shared full batch")
	}
	if len(parallel.data) != 1 {
		t.Fatal("concurrent read allocated a second batch")
	}
	for i := range shared.data {
		if shared.iov[i].Base != &shared.data[i][0] || shared.iov[i].Len != maxUDP {
			t.Fatal("wrong slot or UDP capacity", i)
		}
		if shared.iov[i].Base == parallel.iov[0].Base {
			t.Fatal("concurrent reads share a buffer")
		}
	}
}

func TestReceiveVectorIsolatesPeersAndDatagrams(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	rx := New(srv)
	var peers [2]*Socket
	for i := range peers {
		c, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		peers[i] = New(c)
	}
	for _, fallback := range []bool{false, true} {
		if fallback {
			rx.rx.raw = nil
		}
		if err = rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// A short application buffer consumes just that datagram.
		sizes := []int{8, 4096, 0, 13, 18, 25, 3100, 1, 67, 35, 1200}
		for i, size := range sizes {
			if n, err := peers[i%2].WriteToUDP(bytes.Repeat([]byte{byte(i)}, size), nil, uint8(1+i%2)); err != nil || n != size {
				t.Fatal(n, err)
			}
		}
		var buf [4096]byte
		var first *net.UDPAddr
		for i, size := range sizes {
			b := buf[:]
			if i == 1 {
				b = b[:12]
			}
			n, addr, mark, e := rx.ReadFromUDP(b)
			if i == 1 {
				if !errors.Is(e, io.ErrShortBuffer) {
					t.Fatal(e)
				}
				continue
			}
			if e != nil || n != size || !bytes.Equal(b[:n], bytes.Repeat([]byte{byte(i)}, size)) {
				t.Fatalf("packet %d: %v, n=%d", i, e, n)
			}
			if addr.String() != peers[i%2].LocalAddr().String() {
				t.Fatal(i, addr)
			}
			if size > 0 && rx.CanECN() && peers[i%2].CanECN() && mark != uint8(1+i%2) {
				t.Fatal(i, mark)
			}
			if i == 0 {
				first = addr
			}
		}
		if first.String() != peers[0].LocalAddr().String() {
			t.Fatal("reused address was mutated")
		}
		if rx.rx.batch != nil {
			t.Fatal("empty batch retained")
		}
		if err = rx.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, _, _, e := rx.ReadFromUDP(buf[:]); !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	}
}
