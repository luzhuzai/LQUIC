package transport

import (
	"bytes"
	"testing"
	"testing/synctest"

	"github.com/luzhuzai/LQUIC/internal/recovery"
)

func sendRepeatedBlock(t *testing.T) (*Stream, []byte) {
	t.Helper()
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.writes.UpdateBudget(c.streamPayloadBase())
	block := make([]byte, c.streamPayload(st.ID()))
	for i := range block {
		block[i] = byte(i*17 + 1)
	}
	src := bytes.Repeat(block, 4)
	if n, err := st.WriteFinal(src); err != nil || n != len(src) {
		t.Fatal(n, err)
	}
	clear(src)
	c.drainWritesLocked()
	if len(c.pending) != 4 {
		t.Fatal("bad frame count", len(c.pending))
	}
	for i, q := range c.pending {
		f := mustStream(q.frame)
		if !bytes.Equal(f.Data, block) || f.Offset != uint64(i*len(block)) || f.Fin != (i == 3) ||
			&f.Data[0] != &mustStream(c.pending[0].frame).Data[0] {
			t.Fatal("bad repeated frame", i)
		}
	}
	if err := c.flushLocked(); err != nil || c.spaces[2].next != 4 {
		t.Fatal(err, c.spaces[2].next)
	}
	return st, block
}

func TestRepeatedWriteLateAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, block := sendRepeatedBlock(t)
		c := st.conn
		// ACK the FIN first, declaring the first transmission lost. A
		// sibling ACK must not release storage still needed for retransmit.
		ackManagedPacket(t, c, 3)
		ackManagedPacket(t, c, 1)
		if len(c.pending) != 1 || !bytes.Equal(mustStream(c.pending[0].frame).Data, block) {
			t.Fatal("lost first fragment")
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		ackManagedPacket(t, c, 2)
		p, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || p.Number != 4 || len(p.Frames.Values()) != 1 {
			t.Fatal("missing retransmission")
		}
		f := mustStream(p.Frames.Values()[0])
		if f.Offset != 0 || f.Fin || !bytes.Equal(f.Data, block) {
			t.Fatal("sibling or late ACK changed first fragment")
		}
		ackManagedPacket(t, c, 4)
		if c.recovery.BytesInFlight() != 0 || c.streamManager.PendingDelivery() {
			t.Fatal("incomplete delivery")
		}
	})
}

func TestRepeatedWriteReliableReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, block := sendRepeatedBlock(t)
		c := st.conn
		keep := uint64(len(block) + 31)
		before := c.recovery.BytesInFlight()
		if err := c.resetSendLocked(st.inner, 7, &keep); err != nil {
			t.Fatal(err)
		}
		if c.recovery.BytesInFlight() != before {
			t.Fatal("reset changed packet accounting")
		}
		for i, want := range [][]byte{block, block[:31]} {
			p, ok := c.recovery.ProbePacket(recovery.Application)
			if !ok || p.Number != uint64(i) || len(p.Frames.Values()) != 1 {
				t.Fatal("missing reliable prefix", i)
			}
			f := mustStream(p.Frames.Values()[0])
			if f.Offset != uint64(i*len(block)) || f.Fin || !bytes.Equal(f.Data, want) {
				t.Fatal("corrupted reliable prefix", i)
			}
			ackManagedPacket(t, c, p.Number)
		}
		if _, ok := c.recovery.ProbePacket(recovery.Application); ok {
			t.Fatal("canceled suffix still retransmittable")
		}
		ackManagedPacket(t, c, 2)
		ackManagedPacket(t, c, 3)
		if c.recovery.BytesInFlight() != 0 {
			t.Fatal("retained canceled flight")
		}
	})
}
