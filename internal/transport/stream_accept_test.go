package transport

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestImplicitOpenInOrderWithSparseIDs(t *testing.T) {
	c := resetConnection()
	c.localMaxStreamsBidi = 1 << 60
	c.localMaxStreamsUni = 4
	for _, f := range []wire.Frame{
		wire.MaxStreamDataFrame{StreamID: wire.MaxVarInt - 3, Maximum: 128},
		wire.StopSendingFrame{StreamID: 8, ErrorCode: 3},
		wire.StreamDataBlockedFrame{StreamID: 10, Limit: 64},
	} {
		if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, f); err != nil {
			t.Fatal(f, err)
		}
	}
	if _, ok := c.streamManager.Get(4); ok {
		t.Fatal("eagerly allocated lower-numbered stream")
	}
	for _, id := range []uint64{0, 4, 8, 12, 16} {
		s, err := c.AcceptStream(t.Context())
		if err != nil || s.ID() != id {
			t.Fatal(id, s, err)
		}
		if id == 8 {
			if code, ok := s.StopCode(); !ok || code != 3 {
				t.Fatal(code, ok)
			}
		}
	}
	for _, id := range []uint64{2, 6, 10} {
		s, err := c.AcceptUniStream(t.Context())
		if err != nil || s.ID() != id {
			t.Fatal(id, s, err)
		}
	}
	if n := c.streamManager.SendStreamLimit(wire.MaxVarInt - 3); n != 128 {
		t.Fatal(n)
	}
	for _, f := range []wire.Frame{
		wire.MaxStreamDataFrame{StreamID: 2},
		wire.StopSendingFrame{StreamID: 2},
		wire.StreamDataBlockedFrame{StreamID: 3},
		wire.StreamFrame{StreamID: 3},
		wire.ResetStreamFrame{StreamID: 3},
	} {
		if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, f); !errors.Is(err, errStreamState) {
			t.Fatalf("%#v: %v", f, err)
		}
	}
}

func TestOpenWaitersWakeOnSingleGrant(t *testing.T) {
	c := resetConnection()
	c.state = StateEstablished
	c.nextLocalUniID = 3
	const n = 12
	ids := make(chan uint64, n)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	for i := 0; i < n; i++ {
		go func() {
			st, err := c.OpenUniStreamSync(ctx)
			if err != nil {
				ids <- 0
				return
			}
			ids <- st.ID()
		}()
	}
	for {
		c.mu.Lock()
		blocked := c.creditChanged[1] != nil
		c.mu.Unlock()
		if blocked {
			break
		}
		if ctx.Err() != nil {
			t.Fatal(ctx.Err())
		}
		time.Sleep(time.Millisecond)
	}
	c.mu.Lock()
	if len(c.pending) != 1 {
		c.mu.Unlock()
		t.Fatal("duplicate STREAMS_BLOCKED")
	}
	c.grantStreamsLocked(true, n)
	c.mu.Unlock()
	seen := map[uint64]bool{}
	for i := 0; i < n; i++ {
		select {
		case id := <-ids:
			if id&3 != 3 || seen[id] {
				t.Fatalf("stream ID %d is invalid or duplicated", id)
			}
			seen[id] = true
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func TestBlockedReportsOncePerLimitAndRetiresCopies(t *testing.T) {
	c := resetConnection()
	c.state = StateEstablished
	c.cfg.MaxDatagramSize = 1200
	// SendStream queues rather than encrypting immediately.
	c.keysWrite[tlsquic.LevelApplication] = &packetprotection.Keys{}
	s, err := c.streamManager.Open(3, false, true)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := c.SendStream(3, make([]byte, 100), false); n != 64 || err != nil {
		t.Fatal(n, err)
	}
	for i := 0; i < 10; i++ {
		if n, err := c.SendStream(3, []byte("x"), false); n != 0 || !errors.Is(err, streams.ErrWouldBlock) {
			t.Fatal(n, err)
		}
	}
	if len(c.pending) != 3 || c.pending[0].frame != (wire.DataBlockedFrame{Limit: 64}) || c.pending[1].frame != (wire.StreamDataBlockedFrame{StreamID: 3, Limit: 64}) {
		t.Fatal(c.pending)
	}
	for _, f := range c.pending {
		if c.frameObsoleteLocked(f.frame) {
			t.Fatalf("lost fresh frame %#v", f.frame)
		}
	}
	c.streamManager.UpdateSendStreamLimit(3, 68)
	c.streamManager.UpdateSendLimits(68, 0)
	s.AckData(0, 64, false)
	for _, f := range c.pending {
		if !c.frameObsoleteLocked(f.frame) {
			t.Fatalf("retained superseded frame %#v", f.frame)
		}
	}
	c.pending = nil
	if n, err := c.SendStream(3, make([]byte, 10), false); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if len(c.pending) != 3 || c.pending[0].frame != (wire.DataBlockedFrame{Limit: 68}) || c.pending[1].frame != (wire.StreamDataBlockedFrame{StreamID: 3, Limit: 68}) {
		t.Fatal(c.pending)
	}
}

func TestEarlyDataFlagSurvivesReclamation(t *testing.T) {
	c := resetConnection()
	if err := c.handleFrameLocked(tlsquic.LevelEarly, 2, wire.StreamFrame{StreamID: 2, Fin: true}); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.streamManager.Get(2); ok {
		t.Fatal("empty stream was not reclaimed")
	}
	st, err := c.AcceptUniStream(t.Context())
	if err != nil || !st.WasEarlyData() {
		t.Fatal(err)
	}
}

func TestCanceledStreamReservationTransfersCredit(t *testing.T) {
	c := resetConnection()
	c.state = StateEstablished
	c.nextLocalUniID = 3
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	first, stop := context.WithCancel(ctx)
	defer stop()
	firstDone := make(chan error, 1)
	go func() { _, err := c.OpenUniStreamSync(first); firstDone <- err }()
	waiters := func(want int) {
		for {
			c.mu.Lock()
			n := 0
			for w := c.creditChanged[1]; w != nil; w = w.next {
				n++
			}
			c.mu.Unlock()
			if n == want {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal("waiters", n)
			case <-time.After(time.Millisecond):
			}
		}
	}
	waiters(1)
	second := make(chan *Stream, 1)
	go func() { st, _ := c.OpenUniStreamSync(ctx); second <- st }()
	waiters(2)
	c.mu.Lock()
	c.grantStreamsLocked(true, 1)
	stop()
	if c.reserved[1] != 1 || c.creditChanged[1] == nil {
		c.mu.Unlock()
		t.Fatal("grant woke too many waiters")
	}
	c.mu.Unlock()
	if err := <-firstDone; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	select {
	case st := <-second:
		if st == nil || st.ID() != 3 {
			t.Fatal("lost reservation")
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.reserved[1] != 0 || c.creditChanged[1] != nil || c.creditTail[1] != nil {
		t.Fatal("stale waiters")
	}
}
