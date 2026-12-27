package transport

import (
	"bytes"
	"testing"
	"testing/synctest"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// A probe on a reduced-MTU path can acknowledge only the first fragment.
// Loss of the original still requires retransmission of the remainder and FIN.
func TestFlightMTUProbeThenLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.handshakeConfirmed, c.cfg.DiscoverMTU = true, true
		c.mtu.confirmed = largePayload
		c.writes.UpdateBudget(c.streamPayloadBase())
		want := bytes.Repeat([]byte{0x45, 0x23, 0xff}, 1300)
		if n, err := st.WriteFinal(want); err != nil || n != len(want) {
			t.Fatal(n, err)
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		p, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || len(p.Frames.Values()) != 1 || p.Number != 0 {
			t.Fatal("missing initial packet")
		}
		owner, ok := p.Frames.Values()[0].(*flightStream)
		if !ok || !owner.Fin || !bytes.Equal(want, owner.Data) {
			t.Fatal("expected single managed frame")
		}
		if !c.PacketTooLarge(c.paths.active, p.Bytes) {
			t.Fatal("no MTU fallback")
		}
		n := c.streamPayload(st.ID())
		if n >= len(want) {
			t.Fatal("unexpected MTU", n)
		}
		if err := c.sendPTOProbeLocked(2); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 1)
		if st.inner.NeedsData(0, uint64(n), false) || !st.inner.NeedsData(uint64(n), uint64(len(want)), true) {
			t.Fatal("probe acknowledged wrong byte range or FIN")
		}
		if !owner.Fin || !bytes.Equal(owner.Data, want) {
			t.Fatal("probe changed original")
		}
		for i := 0; i < 2; i++ {
			if err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PingFrame{}}, false, c.paths.active, true); err != nil {
				t.Fatal(err)
			}
		}
		ackManagedPacket(t, c, 3)
		if len(c.pending) != 1 || c.pending[0].frame != owner {
			t.Fatal("lost original was not rescheduled")
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		got := bytes.Clone(want[:n])
		for len(got) < len(want) {
			pkt, found := c.recovery.ProbePacket(recovery.Application)
			if !found || len(pkt.Frames.Values()) != 1 || pkt.Number < 4 {
				t.Fatal("missing repair", len(got))
			}
			f := mustStream(pkt.Frames.Values()[0])
			if f.Offset != uint64(len(got)) || len(f.Data) == 0 || len(f.Data) > n || f.Fin != (len(got)+len(f.Data) == len(want)) {
				t.Fatalf("bad split at %d, offset %d, len %d, FIN %v", len(got), f.Offset, len(f.Data), f.Fin)
			}
			got = append(got, f.Data...)
			ackManagedPacket(t, c, pkt.Number)
		}
		if !bytes.Equal(got, want) || st.inner.NeedsData(0, uint64(len(want)), true) {
			t.Fatal("repair was incomplete")
		}
	})
}

// Reset editing a multi-stream packet must retain the other descriptor.
// Loss of that packet can later put the survivor in its own inline slot.
func TestFlightPackedResetAndLoss(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, _ := queuedStream(t, 1<<20)
		c := a.conn
		c.handshakeConfirmed = true
		other, err := c.streamManager.Open(4, true, true)
		if err != nil {
			t.Fatal(err)
		}
		b := &Stream{conn: c, inner: other}
		data := bytes.Repeat([]byte{0x33}, 512)
		for _, s := range []*Stream{a, b} {
			if n, err := s.WriteFinal(data); err != nil || n != len(data) {
				t.Fatal(n, err)
			}
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		p, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || len(p.Frames.Values()) != 2 {
			t.Fatal("expected packed packet")
		}
		survivor, ok := p.Frames.Values()[1].(*flightStream)
		if !ok || survivor.StreamID != b.ID() {
			t.Fatal("missing second stream")
		}
		prefix := uint64(145)
		if err := c.resetSendLocked(a.inner, 8, &prefix); err != nil {
			t.Fatal(err)
		}
		if f := mustStream(p.Frames.Values()[0]); len(f.Data) != int(prefix) || f.Fin || p.Frames.Values()[1] != survivor {
			t.Fatal("reset damaged the second stream")
		}
		if err := c.sendPTOProbeLocked(2); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 1)
		for i := 0; i < 2; i++ {
			if err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PingFrame{}}, false, c.paths.active, true); err != nil {
				t.Fatal(err)
			}
		}
		ackManagedPacket(t, c, 3)
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		ackManagedPacket(t, c, 4)
		p, ok = c.recovery.ProbePacket(recovery.Application)
		if !ok || p.Number != 5 || len(p.Frames.Values()) != 1 || p.Frames.Single() != survivor || !survivor.Fin || !bytes.Equal(survivor.Data, data) {
			t.Fatal("missing independent survivor")
		}
		ackManagedPacket(t, c, p.Number)
		if a.inner.NeedsReset(prefix) || b.inner.NeedsData(0, uint64(len(data)), true) {
			t.Fatal("wrong delivery state")
		}
	})
}

func TestFlightExtraPathPTOAndLateAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newMigratableRoute(t)
		c.streamManager = streams.NewManager(streams.Config{SendMaxData: 65536, SendMaxStreamData: 65536})
		st, err := c.streamManager.Open(0, true, true)
		if err != nil {
			t.Fatal(err)
		}
		want := bytes.Repeat([]byte{0x54}, 970)
		if _, n, err := st.WriteWithFIN(want, true); err != nil || n != len(want) {
			t.Fatal(n, err)
		}
		sf := wire.StreamFrame{StreamID: 0, Length: true, Fin: true}
		sf.OwnData(want)
		owner := newFlightStream(sf)
		if err := c.sendExtraLocked(r, owner, false, false); err != nil {
			t.Fatal(err)
		}
		if err := c.sendExtraLocked(r, owner, false, true); err != nil {
			t.Fatal(err)
		}
		c.closeExtraLocked(r, true, 0)
		if r.cc.BytesInFlight() != 0 {
			t.Fatal("abandoned path still has outstanding packets")
		}
		if err := c.flushPendingLocked(); err != nil {
			t.Fatal(err)
		}
		if c.spaces[2].next != 3 {
			t.Fatalf("expected PATH_ABANDON and two STREAM copies, got %d packets", c.spaces[2].next)
		}
		old := wire.AckFrame{LargestAcked: 10, Ranges: []wire.AckRange{{Smallest: 9, Largest: 10}}}
		if err := c.handleAckLocked(tlsquic.LevelApplication, 2, old, r); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		p, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || p.Number != 1 || len(p.Frames.Values()) != 1 || p.Frames.Values()[0] != owner || !owner.Fin || !bytes.Equal(owner.Data, want) {
			t.Fatal("old path ACK retired the replacement")
		}
		ackManagedPacket(t, c, 1)
		ackManagedPacket(t, c, 1)
		p, ok = c.recovery.ProbePacket(recovery.Application)
		if !ok || p.Number != 2 || len(p.Frames.Values()) != 1 {
			t.Fatal("detached PTO packet was removed")
		}
		f, ok := p.Frames.Values()[0].(wire.StreamFrame)
		if !ok || !f.Fin || !bytes.Equal(f.Data, want) {
			t.Fatal("probe no longer independent")
		}
		ackManagedPacket(t, c, 2)
		if c.recovery.BytesInFlight() != 0 || st.NeedsData(0, uint64(len(want)), true) {
			t.Fatal("replacement retirement incomplete")
		}
	})
}
