package transport

import (
	"errors"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func blockedInitial(t *testing.T) *Connection {
	t.Helper()
	c := resetConnection()
	c.cfg.MaxDatagramSize, c.cfg.Version = 1200, wire.Version1
	c.cfg.LocalConnID, c.cfg.PeerConnID = []byte("local-id"), []byte("peer--id")
	c.state = StateHandshaking
	c.bytesReceived = 2400
	c.recovery.Congestion.Window = 2400
	var err error
	c.keysWrite[tlsquic.LevelHandshake], c.keysWrite[tlsquic.LevelInitial], err = packetprotection.InitialSecrets([]byte("12345678"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		f := wire.CryptoFrame{Offset: uint64(i * 900), Data: make([]byte, 900)}
		if err := c.sendFramesLocked(tlsquic.LevelHandshake, []wire.Frame{f}, false); err != nil {
			t.Fatal(err)
		}
	}
	// Both lost Initial fragments have been removed from recovery and
	// queued for retransmission. No padded Initial fits the remaining cwnd.
	for i := range 2 {
		c.requeueLocked(0, []any{wire.CryptoFrame{Offset: uint64(i * 900), Data: make([]byte, 900)}})
	}
	if err := c.flushPendingLocked(); err != nil || len(c.pending) != 2 || len(c.out) != 2 {
		t.Fatalf("expected blocked CRYPTO: %v, pending=%d, out=%d", err, len(c.pending), len(c.out))
	}
	return c
}

func TestHandshakeProbeRepairsBlockedInitial(t *testing.T) {
	c := blockedInitial(t)
	before := c.recovery.BytesInFlight()
	if err := c.sendPTOProbeLocked(int(recovery.Handshake)); err != nil {
		t.Fatal(err)
	}
	if len(c.out) != 4 || c.stats.PTOProbes != 2 || len(c.pending) != 1 {
		t.Fatalf("sent %d probes, %d pending, %d datagrams", c.stats.PTOProbes, len(c.pending), len(c.out))
	}
	p, ok := c.recovery.ProbePacket(recovery.Initial)
	if !ok || p.Bytes != 1200 || p.Frames.Values()[0].(wire.CryptoFrame).Offset != 0 ||
		c.pending[0].frame.(wire.CryptoFrame).Offset != 900 {
		t.Fatalf("wrong Initial fragment or padding: %+v", p)
	}
	if c.recovery.BytesInFlight() != before+1200+len(c.out[3].Data) {
		t.Fatal("probes lost flight accounting")
	}
}

func TestHandshakeProbeRespectsAmplificationLimit(t *testing.T) {
	for _, budget := range []uint64{0, 1200} {
		c := blockedInitial(t)
		c.bytesReceived = (c.bytesSent + budget + 2) / 3
		err := c.sendPTOProbeLocked(int(recovery.Handshake))
		want := int(budget / 1200)
		if !errors.Is(err, errAmplificationBlocked) || c.bytesSent > 3*c.bytesReceived ||
			len(c.out) != 2+want || len(c.pending) != 2-want || int(c.stats.PTOProbes) != want {
			t.Fatalf("budget %d: err=%v, sent=%d, pending=%d", budget, err, c.bytesSent, len(c.pending))
		}
	}
}
