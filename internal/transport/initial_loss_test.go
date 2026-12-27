package transport

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Two successive losses of a split ServerHello leave only Handshake
// packets in flight. The peer cannot read them until it has both fragments.
// Omit ACK-only Initials so packet numbers count just the CRYPTO sends.
func TestRecoveryAfterRepeatedServerInitialLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := resetConnection()
		c.state = StateHandshaking
		c.cfg.MaxDatagramSize, c.cfg.Version = 1200, wire.Version1
		c.cfg.LocalConnID, c.cfg.PeerConnID = []byte("server00"), []byte("client00")
		c.keysWrite[tlsquic.LevelInitial] = testKey(t, 1)
		c.keysWrite[tlsquic.LevelHandshake] = testKey(t, 2)
		c.bytesReceived = 2400 // two packets of ClientHello

		// Lose the original Initial flight. Discard both Handshake packets
		// at the client because no Handshake keys are available yet.
		for _, level := range []tlsquic.EncryptionLevel{tlsquic.LevelInitial, tlsquic.LevelHandshake} {
			for i, size := range []int{900, 353} {
				f := wire.CryptoFrame{Offset: uint64(900 * i), Data: make([]byte, size)}
				if err := c.sendFramesLocked(level, []wire.Frame{f}, level == tlsquic.LevelInitial); err != nil {
					t.Fatal(err)
				}
			}
		}
		c.bytesReceived += 5 * 1200 // padded client probes before the first server PTO
		probe := func(want recovery.Space) {
			t.Helper()
			space, at := c.recovery.LossAlarm()
			if space != want || at.IsZero() {
				t.Fatalf("alarm %v at %v, want %v", space, at, want)
			}
			time.Sleep(time.Until(at))
			if err := c.OnTimer(time.Now()); err != nil {
				t.Fatal(err)
			}
		}
		ack := func(pn uint64) {
			t.Helper()
			time.Sleep(10 * time.Millisecond)
			c.bytesReceived += 1200
			a := wire.AckFrame{LargestAcked: pn, Ranges: []wire.AckRange{{Smallest: pn, Largest: pn}}}
			if err := c.handleAckLocked(tlsquic.LevelInitial, 0, a, nil); err != nil {
				t.Fatal(err)
			}
			// The retransmissions belong to the next recovery period.
			time.Sleep(time.Microsecond)
			if err := c.flushLocked(); err != nil {
				t.Fatal(err)
			}
		}

		probe(recovery.Initial)
		ack(2) // first fragment only, lose both retransmissions 3 and 4
		probe(recovery.Handshake)
		probe(recovery.Initial)
		ack(5) // duplicate first fragment, second window reduction
		t.Logf("second loss cwnd=%d flight=%d", c.recovery.Congestion.Window, c.recovery.BytesInFlight())
		if c.stats.LostPackets != 4 || c.recovery.CanSend(1200) || len(c.pending) != 2 {
			t.Fatalf("expected two blocked Initials, losses=%d cwnd=%d flight=%d pending=%d",
				c.stats.LostPackets, c.recovery.Congestion.Window, c.recovery.BytesInFlight(), len(c.pending))
		}

		for i := range 2 {
			probe(recovery.Handshake)
			p, ok := c.recovery.ProbePacket(recovery.Initial)
			if !ok || p.Frames.Values()[0].(wire.CryptoFrame).Offset != uint64(900*i) {
				t.Fatalf("Handshake PTO %d did not advance Initial CRYPTO, cwnd=%d flight=%d pending=%d",
					i, c.recovery.Congestion.Window, c.recovery.BytesInFlight(), len(c.pending))
			}
			ack(p.Number)
		}
	})
}
