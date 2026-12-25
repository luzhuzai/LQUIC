package client

import (
	"context"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
)

// Model a driver that has stopped reading before the client is closed.
// Fill the queue through a real reader. Keep both the Client and a reference
// to the original channel, so simply detaching the channel is insufficient.
func TestCloseReleasesQueuedDatagrams(t *testing.T) {
	for _, size := range []int{1452, 4096} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			peer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer peer.Close()
			udp, err := net.DialUDP("udp4", nil, peer.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			socket := udpio.New(udp)
			queue := make(chan udpInput, 64)
			ctx, cancel := context.WithCancel(t.Context())
			c := &Client{ctx: ctx, cancel: cancel, input: queue,
				sockets: map[transport.Path]*udpio.Socket{socketPath(socket): socket}}
			defer c.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c.packetLoop(ctx, socket, new(transport.Connection))
			}()
			timeout := time.After(3 * time.Second)
			payload := make([]byte, size)
			for len(queue) < cap(queue) {
				for range 8 {
					if _, err := peer.WriteToUDP(payload, udp.LocalAddr().(*net.UDPAddr)); err != nil {
						t.Fatal(err)
					}
				}
				select {
				case <-timeout:
					t.Fatal("reader never reached backpressure")
				case <-time.After(time.Millisecond):
				}
			}
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-timeout:
				t.Fatal("reader blocked during close")
			case <-done:
			}
			count, held := len(queue), 0
			for len(queue) > 0 {
				packet := <-queue
				held += cap(packet.buf)
				udpio.ReleaseDatagram(packet.buf)
			}
			t.Logf("after close: %d queued, %d B of packet capacity, %d sockets", count, held, len(c.sockets))
			if count != 0 || c.input != nil || len(c.sockets) != 0 {
				t.Fatal("closed client retained receive state")
			}
		})
	}
}
