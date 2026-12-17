package transport

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestDatagramQueueDrops(t *testing.T) {
	c := keepAliveConnection(t)
	c.cfg.TransportParameters.MaxDatagramFrameSize = 100
	c.datagrams = make(chan []byte, 1)
	for n := range 3 {
		if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.DatagramFrame{Data: []byte{byte(n)}}); err != nil {
			t.Fatal(err)
		}
	}
	if c.Stats().DatagramsDropped != 2 || (<-c.datagrams)[0] != 0 {
		t.Fatal("full datagram queue accounting")
	}
}

func TestLostPacketTypes(t *testing.T) {
	if lostPacketType(2, recovery.SentPacket{Early: true}) != "0RTT" {
		t.Fatal("early data is not 1-RTT")
	}
	for i, typ := range []string{"initial", "handshake", "1RTT"} {
		if lostPacketType(i, recovery.SentPacket{}) != typ {
			t.Fatal(i)
		}
	}
}
