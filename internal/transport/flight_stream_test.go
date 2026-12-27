package transport

import (
	"bytes"
	"testing"
	"testing/synctest"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func sendManagedFrame(t *testing.T) (*Stream, []byte) {
	t.Helper()
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	data := bytes.Repeat([]byte{0xa5}, 1024)
	if n, err := st.WriteFinal(data); err != nil || n != len(data) {
		t.Fatal(n, err)
	}
	if err := c.flushLocked(); err != nil {
		t.Fatal(err)
	}
	p, ok := c.recovery.ProbePacket(recovery.Application)
	if !ok || len(p.Frames.Values()) != 1 || p.Number != 0 {
		t.Fatal("missing first transmission")
	}
	f, ok := p.Frames.Values()[0].(*flightStream)
	if !ok || p.Frames.Single() != f || !bytes.Equal(f.Data, data) || !f.Fin {
		t.Fatal("expected a single owned frame")
	}
	return st, data
}

func ackManagedPacket(t *testing.T, c *Connection, pn uint64) {
	t.Helper()
	a := wire.AckFrame{LargestAcked: pn, Ranges: []wire.AckRange{{Smallest: pn, Largest: pn}}}
	if err := c.handleAckLocked(tlsquic.LevelApplication, 2, a, nil); err != nil {
		t.Fatal(err)
	}
}

func TestManagedPTOHasIndependentStorage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, first := range []uint64{0, 1} {
			st, data := sendManagedFrame(t)
			c := st.conn
			if err := c.sendPTOProbeLocked(2); err != nil {
				t.Fatal(err)
			}
			ackManagedPacket(t, c, first)
			p, ok := c.recovery.ProbePacket(recovery.Application)
			if !ok || p.Number != 1-first || len(p.Frames.Values()) != 1 {
				t.Fatal(first, "missing other transmission")
			}
			_, owned := p.Frames.Values()[0].(*flightStream)
			if owned != (first == 1) {
				t.Fatal("probe must be a separate value")
			}
			f := mustStream(p.Frames.Values()[0])
			if !f.Fin || !bytes.Equal(f.Data, data) {
				t.Fatal("ACK invalidated the remaining transmission")
			}
			ackManagedPacket(t, c, 1-first)
			if c.recovery.BytesInFlight() != 0 {
				t.Fatal("flight not retired")
			}
		}
	})
}

func TestManagedLossTransfersOwnership(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, data := sendManagedFrame(t)
		c := st.conn
		original, _ := c.recovery.ProbePacket(recovery.Application)
		owner := original.Frames.Values()[0]
		for i := 0; i < 3; i++ {
			if err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PingFrame{}}, false, c.paths.active, true); err != nil {
				t.Fatal(err)
			}
		}
		ackManagedPacket(t, c, 3)
		if len(c.pending) != 1 || c.pending[0].frame != owner {
			t.Fatal("lost frame not transferred")
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		p, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || p.Number != 4 || len(p.Frames.Values()) != 1 || p.Frames.Values()[0] != owner || !bytes.Equal(mustStream(p.Frames.Values()[0]).Data, data) {
			t.Fatal("late ACK invalidated replacement transmission")
		}
		ackManagedPacket(t, c, 4)
	})
}

func TestManagedReliableResetKeepsPrefix(t *testing.T) {
	st, data := sendManagedFrame(t)
	c := st.conn
	keep := uint64(577)
	if err := c.resetSendLocked(st.inner, 9, &keep); err != nil {
		t.Fatal(err)
	}
	p, ok := c.recovery.ProbePacket(recovery.Application)
	if !ok || len(p.Frames.Values()) != 1 {
		t.Fatal("missing prefix")
	}
	owner, ok := p.Frames.Values()[0].(*flightStream)
	if !ok || p.Frames.Single() != owner {
		t.Fatal("reset discarded the managed prefix carrier")
	}
	f := mustStream(p.Frames.Values()[0])
	if f.Fin || !bytes.Equal(f.Data, data[:keep]) {
		t.Fatal("lost reliable prefix")
	}
	ackManagedPacket(t, c, 0)
}

func TestManagedFINPreservesCarrier(t *testing.T) {
	f := newFlightStream(wire.StreamFrame{StreamID: 4, Offset: 8, Data: []byte("body"), Length: true})
	defer f.release()
	q := []queuedFrame{{level: tlsquic.LevelApplication, frame: f}}
	if !mergePendingFIN(q, 4, 12) || !f.Fin || q[0].frame != f {
		t.Fatal("standalone FIN discarded the managed carrier")
	}
	if mergePendingFIN(q, 4, 12) {
		t.Fatal("merged FIN twice")
	}
}

func mustStream(v any) wire.StreamFrame {
	f, ok := outgoingStream(v)
	if !ok {
		panic("transport: expected a scheduled STREAM frame")
	}
	return f
}
