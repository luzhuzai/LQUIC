package transport

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Keep expected data outside the chunk. The caller releases the producer's reference.
func sendTestChunk(t *testing.T, s *Stream, b *wire.SendChunk, want []byte) {
	t.Helper()
	copy(b.Bytes(), want)
	if n, err := WriteChunk(s, b, 0, len(want)); n != len(want) || err != nil {
		t.Fatal(n, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.conn.flushLocked(); err != nil {
		t.Fatal(err)
	}
}

// The returned packet is borrowed until the next change to recovery state.
func checkChunkPacket(t *testing.T, c *Connection, pn uint64, off int, want []byte, fin bool) recovery.SentPacket {
	t.Helper()
	p, ok := c.recovery.ProbePacket(recovery.Application)
	if !ok || p.Number != pn || len(p.Frames.Values()) != 1 {
		t.Fatalf("expected one STREAM in packet %d, got packet %d with %d frames", pn, p.Number, len(p.Frames.Values()))
	}
	f := mustStream(p.Frames.Values()[0])
	if f.Offset != uint64(off) || f.Fin != fin || !bytes.Equal(f.Data, want) {
		t.Fatalf("bad STREAM in packet %d: offset %d, length %d, FIN %v", pn, f.Offset, len(f.Data), f.Fin)
	}
	return p
}

func TestWriteChunkPartialDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 64)
		c := s.conn
		want := make([]byte, 1024)
		for i := range want {
			want[i] = byte(i)
		}
		if err := s.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		b := wire.AcquireChunk()
		defer b.Release()
		const start = 3
		copy(b.Bytes()[start:], want)
		n, err := WriteChunk(s, b, start, start+len(want))
		if n != 64 || !errors.Is(err, os.ErrDeadlineExceeded) || s.inner.SendOffset() != 64 {
			t.Fatal(n, err, s.inner.SendOffset())
		}
		c.drainWritesLocked()
		if len(c.pending) == 0 {
			t.Fatal("lost the admitted prefix")
		}
		f := mustStream(c.pending[len(c.pending)-1].frame)
		if len(f.Data) != n || cap(f.Data) != n || &f.Data[0] != &b.Bytes()[start] || f.Offset != 0 || f.Fin {
			t.Fatal("expected a bounded view of only the admitted prefix")
		}

		if err := s.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		c.streamManager.UpdateSendLimits(2048, 2048)
		c.streamManager.UpdateSendStreamLimit(s.ID(), 2048)
		if m, err := WriteChunk(s, b, start+n, start+len(want)); m != len(want)-n || err != nil {
			t.Fatal(m, err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		checkChunkPacket(t, c, 0, 0, want[:n], false)
		ackManagedPacket(t, c, 0)
		checkChunkPacket(t, c, 1, n, want[n:], true)
		ackManagedPacket(t, c, 1)
	})
}

func TestWriteChunkPTO(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 1<<20)
		c := s.conn
		c.handshakeConfirmed = true
		want := bytes.Repeat([]byte("probe"), 200)
		b := wire.AcquireChunk()
		defer b.Release()
		sendTestChunk(t, s, b, want)
		if err := c.sendPTOProbeLocked(2); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		p := checkChunkPacket(t, c, 1, 0, want, true)
		// The producer still holds a reference, so comparing addresses is safe.
		if &mustStream(p.Frames.Values()[0]).Data[0] == &b.Bytes()[0] {
			t.Fatal("probe aliases the original chunk")
		}
		ackManagedPacket(t, c, 1)
		if c.recovery.BytesInFlight() != 0 {
			t.Fatal("duplicate delivery left packets in flight")
		}
	})
}

func TestWriteChunkLossAfterMTUReduction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 1<<20)
		c := s.conn
		c.handshakeConfirmed, c.cfg.DiscoverMTU = true, true
		c.mtu.confirmed = largePayload
		c.writes.UpdateBudget(c.streamPayloadBase())
		want := bytes.Repeat([]byte("path fallback"), 225)
		b := wire.AcquireChunk()
		sendTestChunk(t, s, b, want)
		b.Release()
		p := checkChunkPacket(t, c, 0, 0, want, true)
		if !c.PacketTooLarge(c.paths.active, p.Bytes) {
			t.Fatal("expected a smaller path MTU")
		}
		size := c.streamPayload(s.ID())
		if err := c.sendPTOProbeLocked(2); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 1)
		if s.inner.NeedsData(0, uint64(size), false) || !s.inner.NeedsData(uint64(size), uint64(len(want)), true) {
			t.Fatal("probe did not acknowledge just the prefix")
		}

		// Declare the original lost, then deliver its ACK after repair starts.
		for range 2 {
			if err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PingFrame{}}, false, c.paths.active, true); err != nil {
				t.Fatal(err)
			}
		}
		ackManagedPacket(t, c, 3)
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		ackManagedPacket(t, c, 0)
		for off, pn := size, uint64(4); off < len(want); off, pn = off+size, pn+1 {
			end := min(off+size, len(want))
			checkChunkPacket(t, c, pn, off, want[off:end], end == len(want))
			ackManagedPacket(t, c, pn)
		}
		if s.inner.NeedsData(0, uint64(len(want)), true) {
			t.Fatal("repair left data or FIN unacknowledged")
		}
	})
}

func TestWriteChunkReliableReset(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 1<<20)
		c := s.conn
		c.handshakeConfirmed = true
		c.writes.UpdateBudget(c.streamPayloadBase())
		size := c.streamPayload(s.ID())
		want := make([]byte, 3*size)
		for i := range want {
			want[i] = byte(i / size)
		}
		b := wire.AcquireChunk()
		sendTestChunk(t, s, b, want)
		b.Release()
		// All three fragments share one chunk. Keep one, trim one, drop one.
		keep := size + 137
		if err := s.CancelWriteAt(7, uint64(keep)); err != nil {
			t.Fatal(err)
		}
		checkChunkPacket(t, c, 0, 0, want[:size], false)
		ackManagedPacket(t, c, 0)
		checkChunkPacket(t, c, 1, size, want[size:keep], false)
		ackManagedPacket(t, c, 1)
		p, ok := c.recovery.ProbePacket(recovery.Application)
		reset := wire.ResetStreamAtFrame{StreamID: s.ID(), ErrorCode: 7, FinalSize: uint64(len(want)), ReliableSize: uint64(keep)}
		if !ok || p.Number != 3 || len(p.Frames.Values()) != 1 || p.Frames.Values()[0] != reset {
			t.Fatal("discarded suffix survived or reset was incorrect")
		}
		ackManagedPacket(t, c, 2)
		ackManagedPacket(t, c, 3)
		if s.inner.NeedsReset(uint64(keep)) || s.inner.NeedsData(0, uint64(keep), false) {
			t.Fatal("reliable prefix or reset still outstanding")
		}
	})
}
