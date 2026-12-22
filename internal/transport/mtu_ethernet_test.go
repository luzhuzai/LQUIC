package transport

import (
	"net/netip"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestEthernetProbeAfterJumbo(t *testing.T) {
	for _, local := range []bool{true, false} {
		for _, success := range []bool{true, false} {
			c := confirmedMTU(standardPayload)
			c.state = StateEstablished
			c.addressValidated, c.handshakeConfirmed = true, true
			c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
			c.paths.active.Remote = netip.MustParseAddrPort("192.0.2.1:443")
			c.peerTP.MaxUDPPayloadSize = largePayload
			c.mtu.triedLarge, c.mtu.testing, c.mtu.pn = true, largePayload, 0
			jumbo := recovery.SentPacket{MTUProbe: true, Number: 0, Bytes: largePayload}
			if local {
				if !c.PacketTooLarge(c.paths.active, largePayload) {
					t.Fatal("local failure unhandled")
				}
			} else {
				c.mtuResult(jumbo, false)
				if c.mtu.retry.IsZero() {
					t.Fatal("missing network loss backoff")
				}
				c.mtu.retry = time.Time{}
			}
			if c.packetLimit() != standardPayload || c.mtu.upper != ethernetPayload {
				t.Fatal(c.mtu)
			}
			f := wire.StreamFrame{StreamID: 0, Length: true, Data: make([]byte, 1300)}
			c.pending = []queuedFrame{{level: tlsquic.LevelApplication, frame: f}}
			if err := c.probeMTULocked(); err != nil || len(c.out) != 0 {
				t.Fatal("probe on sparse traffic", err)
			}
			f.Offset = 1300
			c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: f})
			if err := c.probeMTULocked(); err != nil || len(c.out) != 1 || len(c.out[0].Data) != ethernetPayload || c.packetLimit() != standardPayload {
				t.Fatal(c.mtu, err)
			}
			c.mtuResult(jumbo, true)
			if c.packetLimit() != standardPayload || c.mtu.testing != ethernetPayload {
				t.Fatal("late jumbo ACK promoted unconfirmed size")
			}
			p := recovery.SentPacket{MTUProbe: true, Number: c.mtu.pn, Bytes: ethernetPayload}
			want := standardPayload
			if success {
				c.mtuResult(p, true)
				want = ethernetPayload
			} else if local {
				if !c.PacketTooLarge(c.paths.active, ethernetPayload) {
					t.Fatal("failed second probe")
				}
			} else {
				c.mtuResult(p, false)
			}
			c.mtuResult(p, true)
			c.mtu.retry = time.Time{}
			if err := c.probeMTULocked(); err != nil || len(c.out) != 1 || c.packetLimit() != want || c.mtu.upper != want {
				t.Fatal(err, c.mtu)
			}
		}
	}
}

func TestEthernetProbeLimits(t *testing.T) {
	for _, tc := range []struct {
		remote      string
		limit, size int
	}{
		{"[2001:db8::2]:443", largePayload, largePayload},
		{"192.0.2.1:443", ethernetPayload - 1, ethernetPayload - 1},
		{"192.0.2.1:443", ethernetPayload, ethernetPayload},
	} {
		c := confirmedMTU(standardPayload)
		c.paths.active.Remote = netip.MustParseAddrPort(tc.remote)
		c.peerTP.MaxUDPPayloadSize = uint64(tc.limit)
		c.mtu.testing, c.mtu.triedLarge = tc.size, true
		c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: c.mtu.pn, Bytes: tc.size}, false)
		if c.mtu.upper != standardPayload || c.packetLimit() != standardPayload {
			t.Fatal(tc, c.mtu)
		}
	}
}
