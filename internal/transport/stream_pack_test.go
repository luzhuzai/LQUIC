package transport

import (
	"bytes"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestPayloadBudgetUsesActualStreamID(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.cfg.PeerConnID = make([]byte, 8)
	for _, tc := range []struct {
		limit int
		id    uint64
		want  int
	}{
		{standardPayload, 0, 1408}, {standardPayload, 64, 1408}, {standardPayload, 16384, 1408},
		{standardPayload, 1 << 30, 1404}, {ethernetPayload, 16384, 1428},
		{ethernetPayload, 1 << 30, 1424},
	} {
		c.cfg.MaxDatagramSize = tc.limit
		if got := c.streamPayload(tc.id); got != tc.want {
			t.Fatalf("limit %d stream %d payload %d, want %d", tc.limit, tc.id, got, tc.want)
		}
	}
}

func TestManagedQueueFillsBlockBeforeSplitting(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.cfg.PeerConnID = make([]byte, 8)
	c.cfg.MaxDatagramSize = standardPayload
	c.writes.UpdateBudget(c.streamPayloadBase())
	inner, err := c.streamManager.Open(16384, true, true)
	if err != nil {
		t.Fatal(err)
	}
	stream := &Stream{c, inner}
	data := bytes.Repeat([]byte{0x42}, 1408*2)
	if n, err := stream.WriteFinal(data); err != nil || n != len(data) {
		t.Fatal(n, err)
	}
	c.drainWritesLocked()
	if len(c.pending) != 2 {
		t.Fatalf("two blocks used %d frames", len(c.pending))
	}
	for i, q := range c.pending {
		sf := mustStream(q.frame)
		if len(sf.Data) != 1408 || cap(sf.Data) != 1408 || sf.Offset != uint64(1408*i) || sf.Fin != (i == 1) {
			t.Fatal("incorrect frame size, backing class or offset")
		}
	}
}

func TestTailStreamLengthAndACKBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.handshakeConfirmed = true
		c.cfg.PeerConnID = make([]byte, 8)
		c.cfg.MaxDatagramSize = standardPayload
		c.writes.UpdateBudget(c.streamPayloadBase())
		ps := &c.spaces[2]
		// 1452 - 26 (short header and tag) - 1410 (one STREAM
		// without a length) leaves precisely 16 bytes for this ACK.
		ps.record(1<<30, time.Now())
		ps.ecn.ECT0 = 64
		ps.scheduleAck(time.Now(), true, 0)
		a, err := c.ackFrameLocked(2).AppendTo(nil)
		if err != nil || len(a) != 16 {
			t.Fatal("ACK size", len(a), err)
		}
		want := bytes.Repeat([]byte{0xab}, 1408)
		if n, err := st.WriteFinal(want); err != nil || n != len(want) {
			t.Fatal(n, err)
		}
		if err := c.flushLocked(); err != nil {
			t.Fatal(err)
		}
		if len(c.out) != 1 || len(c.out[0].Data) != standardPayload || ps.ackPending {
			t.Fatal("ACK did not fit exactly", len(c.out))
		}
		fs, err := wire.ParseFrames(c.txPlain[:standardPayload-26])
		if err != nil || len(fs) != 2 {
			t.Fatal("failed to parse ACK and STREAM", err)
		}
		sf := mustStream(fs[1])
		if sf.Length || !sf.Fin || !bytes.Equal(sf.Data, want) {
			t.Fatal("bad final STREAM")
		}
		p, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || len(p.Frames.Values()) != 1 || !mustStream(p.Frames.Values()[0]).Length {
			t.Fatal("modified recovery copy")
		}
		ackManagedPacket(t, c, p.Number)
	})
}

func TestTailStreamPreservesPriorLengthAndEmptyFIN(t *testing.T) {
	for _, tail := range [][]byte{{9}, nil} {
		st, _ := queuedStream(t, 1<<20)
		c := st.conn
		c.handshakeConfirmed = true
		c.cfg.PeerConnID = make([]byte, 8)
		frames := []wire.Frame{wire.StreamFrame{Data: []byte("A"), Length: true}, wire.StreamFrame{Offset: 1, Data: tail, Length: true, Fin: true}}
		if err := c.writeRouteLocked(tlsquic.LevelApplication, frames, false, c.paths.active, false, nil); err != nil {
			t.Fatal(err)
		}
		payload := len(c.out[len(c.out)-1].Data) - 26
		fs, err := wire.ParseFrames(c.txPlain[:payload])
		if err != nil || len(fs) != 2 {
			t.Fatal("cannot parse streams", len(fs), err)
		}
		first, last := mustStream(fs[0]), mustStream(fs[1])
		if !first.Length || !bytes.Equal(first.Data, []byte("A")) || last.Length != (len(tail) == 0) || !bytes.Equal(last.Data, tail) || !last.Fin {
			t.Fatal("bad STREAM boundaries", first, last)
		}
	}
}

func TestOnlyLastStreamCanSpendLength(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.cfg.MaxDatagramSize = standardPayload
	c.cfg.PeerConnID = make([]byte, 8)
	// Header and tag are 26 B. A delimited first STREAM costs 704 B.
	// The second one has a 2 B offset and an implicit length.
	for _, tc := range []struct{ tail, want int }{{718, 2}, {719, 1}} {
		a := wire.StreamFrame{Length: true, Data: make([]byte, 700)}
		b := wire.StreamFrame{Length: true, Offset: 700, Data: make([]byte, tc.tail)}
		c.pending = []queuedFrame{{level: tlsquic.LevelApplication, frame: a}, {level: tlsquic.LevelApplication, frame: b}}
		var group [4]wire.Frame
		if _, n, _ := c.composeLocked(0, 2, group[:0]); n != tc.want {
			t.Fatalf("tail %d packed %d", tc.tail, n)
		}
	}
}

func TestEqualFullStreamSegmentsRemainEqual(t *testing.T) {
	for _, limit := range []int{standardPayload, ethernetPayload} {
		var prev int
		for i := 0; i < 3; i++ {
			st, _ := queuedStream(t, 1<<20)
			c := st.conn
			c.cfg.MaxDatagramSize = limit
			c.cfg.PeerConnID = make([]byte, 8)
			c.handshakeConfirmed = true
			const id = 16384
			size := c.streamPayload(id)
			frame := wire.StreamFrame{StreamID: id, Offset: uint64(65536 + i*size), Length: true, Data: make([]byte, size), Fin: i == 2}
			if err := c.writeRouteLocked(tlsquic.LevelApplication, []wire.Frame{newFlightStream(frame)}, false, c.paths.active, false, nil); err != nil {
				t.Fatal(err)
			}
			if got := len(c.out[0].Data); got != 26+1+4+4+size || (i > 0 && got != prev) || got > limit {
				t.Fatalf("limit %d previous %d current %d", limit, prev, got)
			} else {
				prev = got
			}
		}
	}
}

func TestManagedBulkTurnLimits(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.handshakeConfirmed = true
	c.recovery.Congestion.Window = 2 * bulkFloor
	const short = bulkTurn / 2
	for _, tc := range []struct {
		name                                     string
		limit, pending, payload, packets, budget int
	}{
		{"sparse", largePayload, 6, 4000, batchSlots, short},
		{"jumbo", largePayload, 7, 4000, batchSlots, bulkTurn},
		{"many", largePayload, 64, 4000, batchSlots, bulkTurn},
		{"tiny", largePayload, 64, 120, batchSlots, short},
		{"intermediate", 2048, 32, 1600, batchSlots, short},
		{"ordinary", standardPayload, batchSlots, 1400, batchSlots, short},
		{"double", ethernetPayload, batchSlots + 1, 1400, bulkSlots, bulkTurn},
	} {
		c.mtu.confirmed = tc.limit
		c.pending = nil
		for i := range tc.pending {
			f := wire.StreamFrame{StreamID: 0, Offset: uint64(i * tc.payload), Data: make([]byte, tc.payload)}
			c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: f})
		}
		if packets, budget := c.sendTurnLocked(); packets != tc.packets || budget != tc.budget {
			t.Fatalf("%s got %d packets %d bytes", tc.name, packets, budget)
		}
	}
	c.mtu.confirmed = largePayload
	c.recovery.Congestion.Window = 2400
	if packets, budget := c.sendTurnLocked(); packets != bulkSlots || budget != bulkTurn {
		t.Fatal("window fallback did not use the ordinary path")
	}
}

func TestManagedJumboTurnRespectsCreditAndResumes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		for _, limited := range []bool{false, true} {
			st, _ := queuedStream(t, 1<<20)
			c := st.conn
			c.handshakeConfirmed = true
			c.mtu.confirmed = largePayload
			c.recovery.Congestion.Window = 2 * bulkFloor
			if limited {
				c.recovery.Congestion.Window = 2 * largePayload
			}
			c.writes.UpdateBudget(c.streamPayloadBase())
			width := c.streamPayload(st.ID())
			body := bytes.Repeat([]byte{0x76}, batchSlots*width)
			if n, err := st.WriteFinal(body); err != nil || n != len(body) {
				t.Fatal(n, err)
			}
			if err := c.flushLocked(); err != nil {
				t.Fatal(err)
			}
			n := len(c.out)
			if n+len(c.pending) != batchSlots {
				t.Fatal("lost frame", n, len(c.pending))
			}
			if limited {
				if n != 2 || c.recovery.BytesInFlight() > 2*largePayload {
					t.Fatal("ignored congestion window", n)
				}
				c.recovery.Congestion.Window = 2 * bulkFloor
			} else {
				size := c.recovery.BytesInFlight()
				if n < 1 || n >= batchSlots || c.pacingDue.IsZero() || size >= bulkTurn {
					t.Fatal("ignored pacing", n, c.pacingDue, size)
				}
			}
			for len(c.pending) > 0 {
				prev := len(c.pending)
				time.Sleep(time.Second)
				if err := c.flushLocked(); err != nil || len(c.pending) >= prev {
					t.Fatal("stalled", len(c.pending), err)
				}
			}
			for i := range batchSlots {
				ackManagedPacket(t, c, uint64(i))
			}
			if c.recovery.BytesInFlight() != 0 || st.inner.NeedsData(0, uint64(len(body)), true) {
				t.Fatal("retained after delivery")
			}
		}
	})
}
