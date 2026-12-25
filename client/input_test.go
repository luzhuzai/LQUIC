package client

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
)

func TestReaderErrorDoesNotChangeQueuedPackets(t *testing.T) {
	peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	udp, err := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	socket := udpio.New(udp)
	want := socketPath(socket)
	c := Client{input: make(chan udpInput, 3)}
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c.packetLoop(ctx, socket, new(transport.Connection))
	}()
	read := func() udpInput {
		t.Helper()
		select {
		case in := <-c.input:
			t.Cleanup(func() { udpio.ReleaseDatagram(in.buf) })
			return in
		case <-ctx.Done():
			t.Fatal("packet reader did not deliver input")
			return udpInput{}
		}
	}
	send := func(b byte) udpInput {
		t.Helper()
		if _, err := peer.WriteToUDP([]byte{b}, udp.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
		return read()
	}
	first, second := send(1), send(2)
	if err := udp.Close(); err != nil {
		t.Fatal(err)
	}
	failed := read()
	select {
	case <-ctx.Done():
		t.Fatal("reader did not exit")
	case <-done:
	}
	for _, in := range []udpInput{first, second, failed} {
		if in.socket != socket || in.path != want {
			t.Fatal("lost original socket or path")
		}
	}
	if first.udpSource != second.udpSource || first.err != nil || second.err != nil ||
		len(first.buf) != 1 || first.buf[0] != 1 || len(second.buf) != 1 || second.buf[0] != 2 {
		t.Fatal("queued packets lost their shared route or independent data")
	}
	if failed.err == nil || len(failed.buf) != 0 {
		t.Fatal("missing terminal read error")
	}
}

func TestInputQueueCancellationAndBackpressure(t *testing.T) {
	queue := make(chan udpInput, 1)
	first, next := udpInput{ecn: 1}, udpInput{ecn: 2}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if enqueueInput(queue, first, ctx.Done(), nil) || len(queue) != 0 {
		t.Fatal("submitted to a stopped driver")
	}
	if !enqueueInput(queue, first, nil, nil) || len(queue) != 1 {
		t.Fatal("first packet was withheld")
	}
	closed := make(chan struct{})
	close(closed)
	if enqueueInput(queue, next, nil, closed) {
		t.Fatal("submitted to a full queue after shutdown")
	}
	ctx, cancel = context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	sent := make(chan bool, 1)
	go func() { sent <- enqueueInput(queue, next, ctx.Done(), nil) }()
	if got := <-queue; got.ecn != first.ecn {
		t.Fatal("queued packet was replaced")
	}
	if !<-sent || len(queue) != 1 || (<-queue).ecn != next.ecn {
		t.Fatal("packet lost after queue drained")
	}
}

// Hold the driver between the len(queue) check and the receive in drive.
// A concurrent drain would strand it in a blocking receive.
func TestClosePreservesInFlightInput(t *testing.T) {
	queue := make(chan udpInput, 2)
	c := &Client{input: queue}
	if !c.beginInput() || !c.beginInput() {
		t.Fatal("could not register reader and driver")
	}
	for _, b := range []byte{5, 9} {
		queue <- udpInput{buf: udpio.CopyDatagram([]byte{b})}
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c.endInput() // reader exits
	if c.beginInput() {
		t.Fatal("admitted a late migration reader after close")
	}
	if c.input != queue || len(queue) != 2 {
		t.Fatal("shut down the queue while the driver still owns it")
	}
	packet := <-queue
	if packet.buf[0] != 5 {
		t.Fatal("lost the driver's packet")
	}
	udpio.ReleaseDatagram(packet.buf)
	c.endInput() // driver exits
	if c.input != nil || len(queue) != 0 {
		t.Fatal("last user did not reclaim pending input")
	}
}

// InputReleasedForTest lets an external migration test observe cleanup
// without requiring Close to wait for the packet driver.
func (c *Client) InputReleasedForTest() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed && c.inputUsers == 0 && c.input == nil && c.sockets == nil
}
