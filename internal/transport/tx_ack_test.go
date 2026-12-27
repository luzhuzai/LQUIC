package transport

import (
	"bytes"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestOutgoingAckBorrowedStorage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := resetConnection()
		s := &c.spaces[2]
		c.cfg.TransportParameters.AckDelayExponent = 2
		for _, pn := range []uint64{4, 7, 8} {
			s.record(pn, time.Now())
		}
		s.ecn = wire.ECNCounts{ECT0: 2, CE: 1}
		time.Sleep(80 * time.Microsecond)
		var dst [128]byte
		encode := func(space int) []byte {
			var frame wire.Frame = c.ackFrameLocked(space)
			b, err := frame.AppendTo(dst[:0])
			if err != nil {
				t.Fatal(err)
			}
			return b
		}
		if allocs := testing.AllocsPerRun(100, func() { encode(2) }); allocs != 0 {
			t.Fatalf("allocations per ACK: %v", allocs)
		}
		want := wire.AckFrame{LargestAcked: 8, Delay: 20, Ranges: []wire.AckRange{{Smallest: 7, Largest: 8}, {Smallest: 4, Largest: 4}}, ECN: &wire.ECNCounts{ECT0: 2, CE: 1}}
		b, err := want.AppendTo(nil)
		if err != nil || !bytes.Equal(b, encode(2)) {
			t.Fatal("incorrect ECN, ACK delay or ranges", err)
		}
		// Reusing the descriptor for a different number space must clear
		// application-space ECN and delay without modifying receive history.
		c.spaces[1].record(2, time.Now())
		if got := encode(1); !bytes.Equal(got, []byte{2, 2, 0, 0, 0}) {
			t.Fatalf("handshake ACK: %x", got)
		}
		if !bytes.Equal(b, encode(2)) || !slices.Equal(s.ranges, want.Ranges) || s.ecn != *want.ECN {
			t.Fatal("application history changed")
		}
	})
}

func TestOutgoingAckRecoveryAndFeedback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.handshakeConfirmed = true
		ps := &c.spaces[2]
		for _, pn := range []uint64{2, 4} {
			ps.record(pn, time.Now())
		}
		ps.ecn.ECT0 = 2
		ps.scheduleAck(time.Now(), true, 0)
		data := bytes.Repeat([]byte{7}, 768)
		if _, err := st.WriteFinal(data); err != nil {
			t.Fatal(err)
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		pkt, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || len(pkt.Frames.Values()) != 1 || len(c.out) != 1 || ps.ackPending || ps.feedback == nil || c.perf.ACKOnly != 0 || c.perf.Frames != 2 {
			t.Fatal("ACK not combined or retained by recovery")
		}
		sf, ok := outgoingStream(pkt.Frames.Values()[0])
		if !ok || !sf.Fin || !bytes.Equal(sf.Data, data) {
			t.Fatal("missing STREAM payload")
		}
		first := bytes.Clone(c.out[0].Data)
		ps.record(8, time.Now())
		ps.ecn.CE++
		ps.scheduleAck(time.Now(), true, 0)
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		if c.perf.ACKOnly != 1 || c.perf.Frames != 3 || len(c.out) != 2 || !bytes.Equal(first, c.out[0].Data) {
			t.Fatal("ACK reuse changed earlier packet or stats")
		}
		ackManagedPacket(t, c, pkt.Number)
		if c.recovery.BytesInFlight() != 0 || ps.feedback.confirmed != 5 || len(c.ackFrameLocked(2).Ranges) != 1 || len(ps.ranges) != 3 {
			t.Fatal("feedback history lost")
		}
	})
}

func TestOutgoingAckRetryResamplesECN(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.handshakeConfirmed = true
		c.addressValidated = false
		c.bytesReceived = 0
		s := &c.spaces[2]
		s.record(11, time.Now())
		s.ecn.ECT0 = 1
		s.scheduleAck(time.Now(), true, 0)
		if err := c.flushLocked(); err != nil || len(c.out) != 0 || !s.ackPending || s.next != 0 || s.feedback != nil {
			t.Fatal("blocked ACK was committed", err)
		}
		// The retry must re-encode from current packet state after the block.
		c.addressValidated = true
		s.record(19, time.Now())
		s.ecn.CE = 1
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		want := wire.AckFrame{LargestAcked: 19, Ranges: []wire.AckRange{{Smallest: 19, Largest: 19}, {Smallest: 11, Largest: 11}}, ECN: &wire.ECNCounts{ECT0: 1, CE: 1}}
		b, err := want.AppendTo(nil)
		if err != nil || len(c.out) != 1 || !bytes.Equal(c.txPlain[:len(b)], b) {
			t.Fatal("stale ACK after retry", err)
		}
		if s.ackPending || c.perf.ACKOnly != 1 || s.feedback == nil || s.feedback.recent[0].through != 20 || c.recovery.BytesInFlight() != 0 {
			t.Fatal("wrong feedback or flight state")
		}
	})
}

func TestOutgoingAckSeparatePathCounters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, r := newMigratableRoute(t)
		c.perf = new(PerformanceStats)
		c.cfg.TransportParameters.AckDelayExponent = 2
		primary := &c.spaces[2]
		primary.ecn.ECT0 = 2
		primary.record(0, time.Now())
		primary.record(9, time.Now())
		r.pn.ecn.CE = 1
		r.pn.record(7, time.Now())
		r.pn.scheduleAck(time.Now(), true, 0)
		time.Sleep(40 * time.Microsecond)
		check := func(i int, path Path, want wire.PathAckFrame) {
			t.Helper()
			if err := c.flushLocked(); err != nil {
				t.Fatal(err)
			}
			b, err := want.AppendTo(nil)
			if err != nil || len(c.out) != i+1 || c.out[i].Path != path || !bytes.Equal(c.txPlain[:len(b)], b) {
				t.Fatal("incorrect PATH_ACK", i, err)
			}
			if c.perf.ACKOnly != uint64(i+1) || primary.feedback != nil || r.pn.feedback != nil || r.cc.BytesInFlight() != 0 || c.recovery.BytesInFlight() != 0 {
				t.Fatal("PATH_ACK accounting", i)
			}
		}
		check(0, r.path, wire.PathAckFrame{PathID: 1, LargestAcked: 7, Delay: 10, Ranges: []wire.AckRange{{Smallest: 7, Largest: 7}}, ECN: &wire.ECNCounts{CE: 1}})
		primary.scheduleAck(time.Now(), true, 0)
		check(1, c.paths.active, wire.PathAckFrame{PathID: 0, LargestAcked: 9, Delay: 10, Ranges: []wire.AckRange{{Smallest: 9, Largest: 9}, {Smallest: 0, Largest: 0}}, ECN: &wire.ECNCounts{ECT0: 2}})
		if primary.ackPending || r.pn.ackPending {
			t.Fatal("pending ACK left on a path")
		}
	})
}
