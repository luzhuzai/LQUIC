package transport

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func confirmedMTU(limit int) *Connection {
	c := resetConnection()
	c.cfg.MaxDatagramSize, c.cfg.DiscoverMTU = 1200, true
	c.peerTP.MaxUDPPayloadSize = uint64(limit)
	c.spaces[2].next = 1 // packet zero confirmed this size
	c.mtu = mtuState{confirmed: limit, upper: limit}
	return c
}

// Withhold ACKs for the larger packets and acknowledge only the last
// three. This exercises recovery's packet threshold even without a PTO.
func mtuLossBurst(t *testing.T, c *Connection, count, large, small int) wire.AckFrame {
	t.Helper()
	for i := range count + 3 {
		size := large
		if i >= count {
			size = small
		}
		p := recovery.SentPacket{Number: c.spaces[2].next, Bytes: size, InFlight: true, AckEliciting: true, SentAt: time.Now()}
		if err := c.recovery.OnPacketSent(recovery.Application, p); err != nil {
			t.Fatal(err)
		}
		c.spaces[2].next++
	}
	last := c.spaces[2].next - 1
	return wire.AckFrame{LargestAcked: last, Ranges: []wire.AckRange{{Smallest: last - 2, Largest: last}}}
}

func TestMTUBurstAcrossACKs(t *testing.T) {
	c := confirmedMTU(standardPayload)
	var acks []wire.AckFrame
	for _, count := range []int{100, 100, 54} {
		acks = append(acks, mtuLossBurst(t, c, count, 1430, 64))
	}
	for _, ack := range acks {
		if err := c.handleAckLocked(tlsquic.LevelApplication, 2, ack, nil); err != nil {
			t.Fatal(err)
		}
	}
	if c.stats.LostPackets != 254 || c.stats.MTUFallbacks != 0 || c.mtu.loss.flights != 1 {
		t.Fatalf("losses=%d fallbacks=%d mtu=%+v", c.stats.LostPackets, c.stats.MTUFallbacks, c.mtu)
	}
	// Large packets in the next flight arrive normally.
	ack := mtuLossBurst(t, c, 0, 0, 1430)
	if err := c.handleAckLocked(tlsquic.LevelApplication, 2, ack, nil); err != nil || c.mtu.loss.flights != 0 {
		t.Fatal(err, c.mtu)
	}
}

func TestMTUBlackHoleWithSmallerPacketsDelivered(t *testing.T) {
	for _, tc := range []struct{ limit, delivered int }{{standardPayload, 1200}, {largePayload, 1430}} {
		c := confirmedMTU(tc.limit)
		for i := 1; i <= 3; i++ {
			ack := mtuLossBurst(t, c, 1, tc.limit-22, tc.delivered)
			if err := c.handleAckLocked(tlsquic.LevelApplication, 2, ack, nil); err != nil {
				t.Fatal(err)
			}
			if i < 3 && c.stats.MTUFallbacks != 0 {
				t.Fatal("premature fallback", tc, i)
			}
		}
		if c.stats.LostPackets != 3 || c.stats.PTOProbes != 0 || c.stats.MTUFallbacks != 1 || c.packetLimit() != 1200 {
			t.Fatalf("missing fallback at %d: losses=%d mtu=%+v", tc.limit, c.stats.LostPackets, c.mtu)
		}
	}
}

func TestMTUReorderedFeedback(t *testing.T) {
	c := confirmedMTU(standardPayload)
	c.mtu.testing, c.mtu.pn = largePayload, 17
	c.spaces[2].next = 19
	c.mtuResult(recovery.SentPacket{Number: 18, Bytes: 1430}, true)
	c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: 17}, true)
	c.mtuResult(recovery.SentPacket{Number: 16, Bytes: 1430}, false)
	if c.mtu.loss.flights != 0 || c.mtu.loss.last != 18 {
		t.Fatal("loss predating probe", c.mtu)
	}
	c.spaces[2].next = 21
	c.mtuResult(recovery.SentPacket{Number: 20, Bytes: 4000}, false)
	c.mtuResult(recovery.SentPacket{Number: 19, Bytes: 4000}, true)
	if c.mtu.jumboLoss.flights != 1 || c.mtu.loss.flights != 1 {
		t.Fatal("stale ACK superseded newer loss", c.mtu)
	}
	c.spaces[2].next = 23
	c.mtuResult(recovery.SentPacket{Number: 22, Bytes: 4000}, true)
	c.mtuResult(recovery.SentPacket{Number: 21, Bytes: 4000}, false)
	if c.mtu.jumboLoss.flights != 0 || c.mtu.loss.flights != 0 {
		t.Fatal("stale loss superseded newer ACK", c.mtu)
	}
}

func TestMTUBlackHoleWithoutACKs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := confirmedMTU(standardPayload)
		c.state, c.addressValidated, c.handshakeConfirmed = StateEstablished, true, true
		c.recovery.SetHandshakeConfirmed()
		c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
		c.streamManager = streams.NewManager(streams.Config{SendMaxData: 4096, SendMaxStreamData: 4096, MaxStreamBufferedBytes: 4096})
		s, err := c.streamManager.Open(3, false, true)
		if err != nil {
			t.Fatal(err)
		}
		data := make([]byte, 1350)
		if _, n, err := s.Write(data); err != nil || n != len(data) {
			t.Fatal(n, err)
		}
		f := wire.StreamFrame{StreamID: 3, Data: data, Length: true}
		if err := c.sendFramesLocked(tlsquic.LevelApplication, []wire.Frame{f}, false); err != nil {
			t.Fatal(err)
		}
		for i := 1; i <= 2; i++ {
			space, at := c.recovery.LossAlarm()
			if space != recovery.Application || at.IsZero() {
				t.Fatal(space, at)
			}
			time.Sleep(time.Until(at))
			if err := c.OnTimer(time.Now()); err != nil {
				t.Fatal(err)
			}
			if len(c.out) != i+1 || (len(c.out[i].Data) > 1200) != (i == 1) {
				t.Fatalf("wrong probe after PTO %d: sent=%d mtu=%+v", i, len(c.out), c.mtu)
			}
		}
		if c.stats.MTUFallbacks != 1 || c.stats.PTOProbes != 2 || len(c.out[2].Data) < 1100 {
			t.Fatal("second PTO did not retransmit STREAM at reduced size")
		}
	})
}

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

func TestManagedPayloadFitsOriginalBlock(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.cfg.PeerConnID = make([]byte, 8)
	for limit := 1200; limit <= standardPayload; limit++ {
		c.cfg.MaxDatagramSize = limit
		for _, id := range []uint64{0, 64, 16384, 1 << 30} {
			n := c.streamPayload(id)
			base := limit - 1 - wire.MaxConnectionIDLen - 4 - 16 - 1 - 8 - 4 - wire.VarIntLen(id)
			b := wire.CopyStreamBlock(make([]byte, base))
			if n < base || n > cap(b) || n+1+len(c.cfg.PeerConnID)+4+16+1+8+2+wire.VarIntLen(id) > limit {
				t.Fatalf("limit %d stream %d payload %d baseline %d block %d", limit, id, n, base, cap(b))
			}
			wire.ReleaseStreamBlock(b)
		}
	}
	for limit, want := range map[int]int{1200: 1152, standardPayload: 1408} {
		c.cfg.MaxDatagramSize = limit
		if got := c.streamPayload(0); got != want {
			t.Fatalf("limit %d payload %d want %d", limit, got, want)
		}
	}
}

func TestManagedPayloadRechecksCIDAndCredit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.cfg.MaxDatagramSize, c.handshakeConfirmed = standardPayload, true
		c.cfg.PeerConnID = make([]byte, 8)
		c.writes.UpdatePayload(c.streamPayloadBase())
		want := bytes.Repeat([]byte{17, 31}, 704)
		if n, err := st.WriteFinal(want); err != nil || n != len(want) {
			t.Fatal(n, err)
		}
		cc := &c.recovery.Congestion
		cc.BytesInFlight = cc.Window
		if err := c.flushLocked(); err != nil || len(c.pending) != 1 || len(c.out) != 0 || c.perf.CongestionBlocked != 1 {
			t.Fatal(err, len(c.pending), len(c.out), c.perf.CongestionBlocked)
		}
		c.cfg.PeerConnID = make([]byte, wire.MaxConnectionIDLen)
		c.fitStreamLocked(0)
		if len(c.pending) != 2 {
			t.Fatal("expected split after destination CID changed")
		}
		a, b := mustStream(c.pending[0].frame), mustStream(c.pending[1].frame)
		if a.Fin || !b.Fin || a.Offset != 0 || b.Offset != uint64(len(a.Data)) ||
			!bytes.Equal(a.Data, want[:len(a.Data)]) || !bytes.Equal(b.Data, want[len(a.Data):]) {
			t.Fatal("incorrect data, offset or FIN")
		}
		cc.BytesInFlight = 0
		if err := c.flushLocked(); err != nil || len(c.pending) != 0 || len(c.out) == 0 {
			t.Fatal(err, len(c.pending), len(c.out))
		}
	})
}
