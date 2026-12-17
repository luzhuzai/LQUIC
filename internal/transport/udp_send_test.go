package transport

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/udpio"
)

type testUDPRoute struct {
	socket *udpio.Socket
	wait   <-chan struct{}
}

func (r testUDPRoute) Destination(Path) (*udpio.Socket, *net.UDPAddr, error) {
	if r.wait != nil {
		<-r.wait
	}
	return r.socket, nil, nil
}

func (testUDPRoute) WriteError(_ *Connection, _ Path, err error) error { return err }

func TestUDPSenderOwnershipAndFailure(t *testing.T) {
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
	socket := udpio.New(tx)
	events := make(chan uint64, 64)
	c, err := NewConnection(ConnConfig{
		Role: Client, PeerConnID: []byte("server01"), TLSConfig: &tls.Config{ServerName: "localhost"},
		StreamTrace: func(e StreamEvent) {
			if e.Kind == StreamSent {
				events <- e.StreamID
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(nil)
	newBatch := func(start, count int) []OutboundDatagram {
		b := make([]OutboundDatagram, count)
		for i := range b {
			b[i].Data = []byte{byte(start + i)}
			b[i].trace = &sendTrace{conn: c, id: uint64(start + i)}
		}
		return b
	}
	var sender UDPSender[testUDPRoute]
	route := testUDPRoute{socket: socket}
	first := sender.Submit(c, route, newBatch(0, 16))
	if !socket.CanTryWrite(nil) {
		if first != nil {
			t.Fatal("blocking-only socket bypassed send queue")
		}
		sender.Stop()
	} else if len(first) != 16 {
		t.Fatalf("first burst not sent immediately: %v", c.Err())
	}
	if len(events) != 16 || sender.Pending() {
		t.Fatalf("first burst not delivered: %v", c.Err())
	}
	ReleaseBatch(c, first)
	next, last := newBatch(16, 16), newBatch(32, 1)
	wait := make(chan struct{})
	queued := sender.Submit(c, testUDPRoute{socket, wait}, next)
	small := sender.Submit(c, route, last)
	if queued != nil || small != nil || len(events) != 16 || !sender.Pending() {
		t.Error("delivery reported before send or queue did not take ownership")
	}
	close(wait)
	sender.Stop()
	if sender.Pending() || last[0].Data != nil || next[15].trace != nil || len(events) != 33 {
		t.Fatal("incomplete drain")
	}
	if err = rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := range 33 {
		var buf [2]byte
		n, _, err := rx.ReadFromUDP(buf[:])
		if n != 1 || err != nil || int(buf[0]) != i || <-events != uint64(i) {
			t.Fatalf("wrong delivery or event order: %d n=%d err=%v", i, n, err)
		}
	}
	// The first queued job fails. Its successor must be released without
	// another write, even when no further transport work is scheduled.
	_ = tx.Close()
	fail := newBatch(33, 1)
	abandoned := newBatch(34, 1)
	sender.queue.Enqueue(udpBatch[testUDPRoute]{conn: c, route: route, batch: fail})
	sender.queue.Enqueue(udpBatch[testUDPRoute]{conn: c, route: route, batch: abandoned})
	sender.Stop()
	if !errors.Is(c.Err(), net.ErrClosed) || fail[0].Data != nil || abandoned[0].Data != nil || len(events) != 0 {
		t.Fatalf("failed send: state=%v error=%v events=%d", c.State(), c.Err(), len(events))
	}
}
