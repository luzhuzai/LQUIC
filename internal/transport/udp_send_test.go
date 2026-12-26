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

func TestBulkBatchOwnership(t *testing.T) {
	c := &Connection{scheduler: &Scheduler{}, pending: make([]queuedFrame, bulkSlots), spareBatch: make([]OutboundDatagram, 0, 2)}
	c.startBatchLocked()
	if cap(c.out) != bulkSlots || cap(c.spareBatch) != 2 {
		t.Fatalf("bulk capacity %d, spare %d", cap(c.out), cap(c.spareBatch))
	}
	// Emulate a blocked writer owning one turn during the next drain.
	first := c.out[:bulkSlots]
	first[0].Data = []byte{7}
	c.out = nil
	c.startBatchLocked()
	second := c.out[:bulkSlots]
	c.out = nil
	second[0].Data = []byte{8}
	if first[0].Data[0] != 7 {
		t.Fatal("overwrote a submitted datagram")
	}
	// Return a short turn after a pacing or credit stall.
	ReleaseBatch(c, second[:1])
	if cap(c.spareBatch) != 2 || first[0].Data[0] != 7 {
		t.Fatal("partial return displaced the spare or outstanding writer")
	}
	c.pending = c.pending[:1]
	c.startBatchLocked()
	if cap(c.out) != 2 || c.spareBatch != nil {
		t.Fatal("sparse turn lost its local spare")
	}
	c.state = StateClosed
	if state, mp := c.scheduler.Finish(c, first); state != StateClosed || mp || c.spareBatch != nil {
		t.Fatal("synchronous return lost state or pinned a full turn")
	}
}

func TestLateWriterAfterAbortDropsSpare(t *testing.T) {
	c := &Connection{state: StateClosing, spareBatch: make([]OutboundDatagram, 0, 16)}
	c.abortStreamsLocked()
	if c.spareBatch != nil {
		t.Fatal("retained spare batch after abort")
	}
	for _, state := range []ConnState{StateClosing, StateDraining, StateClosed} {
		c.state = state
		ReleaseBatch(c, make([]OutboundDatagram, 1, 4))
		if c.spareBatch != nil {
			t.Fatal("late write pinned a fresh spare", state)
		}
	}
}
