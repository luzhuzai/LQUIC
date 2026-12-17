package transport

import (
	"bytes"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestLargeProbeRequiresAckAndHonorsPeerLimit(t *testing.T) {
	for _, limit := range []uint64{1452, 2048, 4096, 65527} {
		c := resetConnection()
		c.state = StateEstablished
		c.addressValidated, c.handshakeConfirmed = true, true
		c.cfg.DiscoverMTU = true
		c.cfg.MaxDatagramSize = 1200
		c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
		c.peerTP.MaxUDPPayloadSize = limit
		c.mtu = mtuState{confirmed: standardPayload, upper: standardPayload}
		f := wire.StreamFrame{StreamID: 0, Length: true, Data: make([]byte, 1300)}
		c.pending = []queuedFrame{{level: tlsquic.LevelApplication, frame: f}}
		if err := c.probeMTULocked(); err != nil || len(c.out) != 0 {
			t.Fatal("probe without bulk demand", err)
		}
		f.Offset = 1300
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: f})
		if err := c.probeMTULocked(); err != nil {
			t.Fatal(err)
		}
		if limit == standardPayload {
			if len(c.out) != 0 {
				t.Fatal("exceeded peer limit")
			}
			continue
		}
		target := min(largePayload, int(limit))
		if len(c.out) != 1 || len(c.out[0].Data) != target || c.packetLimit() != standardPayload {
			t.Fatal(limit, c.mtu, len(c.out))
		}
		c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: c.mtu.pn}, true)
		if c.packetLimit() != target {
			t.Fatal("unconfirmed size", limit, c.mtu)
		}
		c.recovery.Congestion.Window = 2400
		if c.packetLimit() > 2400 {
			t.Fatal("queued packet exceeds reduced window")
		}
	}
}

func TestFailedLargeProbeRetainsConfirmedPath(t *testing.T) {
	for _, local := range []bool{true, false} {
		c := resetConnection()
		c.cfg.DiscoverMTU = true
		c.cfg.MaxDatagramSize = 1200
		c.mtu = mtuState{confirmed: standardPayload, upper: largePayload, testing: largePayload, triedLarge: true, pn: 6}
		if local {
			if !c.PacketTooLarge(c.paths.active, largePayload) {
				t.Fatal("unhandled local rejection")
			}
		} else {
			c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: 6}, false)
		}
		c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: 6}, true)
		if c.mtu.upper != standardPayload || c.packetLimit() != standardPayload || c.mtu.testing != 0 || c.stats.MTUProbeLosses != 1 {
			t.Fatal(c.mtu)
		}
	}
}

func TestLargeStreamFallback(t *testing.T) {
	c := resetConnection()
	c.cfg.MaxDatagramSize = 1200
	f := wire.StreamFrame{StreamID: 4, Offset: 107, Fin: true, Length: true}
	data := bytes.Repeat([]byte("test"), 1000)
	f.OwnData(data)
	c.pending = []queuedFrame{{level: tlsquic.LevelApplication, frame: f}}
	var got []byte
	for i := 0; i < len(c.pending); i++ {
		c.fitStreamLocked(i)
		sf := c.pending[i].frame.(wire.StreamFrame)
		if len(sf.Data) > c.streamPayload(4) || sf.Offset != 107+uint64(len(got)) || sf.Fin != (i == len(c.pending)-1) {
			t.Fatal(i, len(sf.Data), sf.Offset, sf.Fin)
		}
		got = append(got, sf.Data...)
	}
	if !bytes.Equal(got, data) {
		t.Fatal("split corrupted stream")
	}
}
