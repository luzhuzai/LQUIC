package transport

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestRearmDoesNotOverwriteLastWake(t *testing.T) {
	s := NewScheduler()
	defer s.Stop()
	c := bareConnectionForCloseTest()
	s.Attach(c, "peer")
	defer s.Detach(c)
	now := time.Now()
	for i := 0; i < 1000; i++ {
		if conn, key, _ := s.Next(time.Now()); conn != c || key != "peer" {
			t.Fatalf("lost wake %d", i)
		}
		c.pacingDue = now.Add(time.Hour)
		done := make(chan struct{})
		go func() { c.mu.Lock(); c.wakeLocked(); c.wakeLocked(); c.mu.Unlock(); close(done) }()
		s.Rearm(c)
		<-done
		if len(s.queue) != 1 {
			t.Fatal(len(s.queue))
		}
	}
}

func TestDeadlinesAndLossPrecedence(t *testing.T) {
	c := bareConnectionForCloseTest()
	now := time.Unix(1000, 0)
	c.handshakeConfirmed = true
	c.recovery.SetHandshakeConfirmed()
	c.spaces[2].scheduleAck(now, false, time.Millisecond)
	c.pacingDue = now.Add(2 * time.Millisecond)
	if !c.NextDeadline().Equal(now.Add(time.Millisecond)) {
		t.Fatal(c.NextDeadline())
	}
	c.spaces[2].ackPending = false
	if !c.NextDeadline().Equal(c.pacingDue) {
		t.Fatal(c.NextDeadline())
	}
	c.pacingDue = time.Time{}
	c.keyUpdate.readPreviousExpiry = now.Add(3 * time.Second)
	if !c.NextDeadline().Equal(c.keyUpdate.readPreviousExpiry) {
		t.Fatal(c.NextDeadline())
	}
	if n := testing.AllocsPerRun(1000, func() { c.NextDeadline() }); n != 0 {
		t.Fatal(n)
	}
}

func TestMTUFallbackRetainsDataAndFIN(t *testing.T) {
	c := bareConnectionForCloseTest()
	c.cfg.MaxDatagramSize = 1200
	c.mtu.testing, c.mtu.pn = 1452, 17
	c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: 16}, true)
	if c.packetLimit() != 1200 {
		t.Fatal("stale probe grew MTU")
	}
	c.mtuResult(recovery.SentPacket{MTUProbe: true, Number: 17}, true)
	if c.packetLimit() != 1452 {
		t.Fatal("probe ignored")
	}
	data := bytes.Repeat([]byte("ab"), 690)
	f := wire.StreamFrame{StreamID: 4, Offset: 19, Fin: true, Length: true}
	f.OwnData(data)
	c.pending = []queuedFrame{{level: tlsquic.LevelApplication, frame: f}}
	for i := 18; i < 21; i++ {
		c.spaces[2].next = uint64(i + 1)
		c.mtuResult(recovery.SentPacket{Number: uint64(i), Bytes: 1430}, false)
		c.checkBlackHole()
	}
	c.fitStreamLocked(0)
	if c.packetLimit() != 1200 || len(c.pending) != 2 {
		t.Fatal(c.packetLimit(), len(c.pending))
	}
	a, b := c.pending[0].frame.(wire.StreamFrame), c.pending[1].frame.(wire.StreamFrame)
	if a.Fin || !b.Fin || a.Offset+uint64(len(a.Data)) != b.Offset || !bytes.Equal(append(bytes.Clone(a.Data), b.Data...), data) {
		t.Fatal("corrupt split")
	}
}

func TestCoalescedFINAndAck(t *testing.T) {
	c := resetConnection()
	c.perf = new(PerformanceStats)
	c.cfg.MaxDatagramSize = 1200
	c.state, c.handshakeConfirmed, c.addressValidated = StateEstablished, true, true
	_, key, err := packetprotection.InitialSecrets([]byte("12345678"))
	if err != nil {
		t.Fatal(err)
	}
	c.keysWrite[tlsquic.LevelApplication] = key
	if _, err = c.streamManager.Open(0, true, true); err != nil {
		t.Fatal(err)
	}
	data := []byte("data")
	if n, e := c.SendStream(0, data, false); e != nil || n != 4 {
		t.Fatal(n, e)
	}
	clear(data)
	if _, e := c.SendStream(0, nil, true); e != nil {
		t.Fatal(e)
	}
	if len(c.pending) != 1 {
		t.Fatal("empty FIN not merged")
	}
	f := c.pending[0].frame.(wire.StreamFrame)
	if !f.Fin || string(f.Data) != "data" {
		t.Fatal(f)
	}
	c.spaces[2].record(0, time.Now())
	c.spaces[2].scheduleAck(time.Now(), true, 0)
	c.recovery.Congestion.Window = 0
	if err = c.flushLocked(); err != nil || len(c.out) != 1 || len(c.pending) != 1 || c.spaces[2].ackPending {
		t.Fatalf("blocked ACK fallback %v", err)
	}
	if p := c.Stats().Performance; p.CongestionBlocked != 1 || p.FlowBlocked != 0 || p.PacingBlocked != 0 {
		t.Fatalf("congestion blocks = %d, flow control blocks = %d, pacing blocks = %d", p.CongestionBlocked, p.FlowBlocked, p.PacingBlocked)
	}
	c.recovery.Congestion.Window = 12000
	c.spaces[2].scheduleAck(time.Now(), true, 0)
	if err = c.flushLocked(); err != nil || len(c.out) != 2 || len(c.pending) != 0 || c.spaces[2].ackPending {
		t.Fatal("combined packet", err)
	}
	p, ok := c.recovery.ProbePacket(recovery.Application)
	if !ok || len(p.Frames.Values()) != 1 || !p.Frames.Values()[0].(wire.StreamFrame).Fin {
		t.Fatal(p)
	}
}

func BenchmarkPriorityRun(b *testing.B) {
	for _, n := range []int{0, 1, 16, 256} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			c := resetConnection()
			c.streamPriorities = map[uint64]StreamPriority{}
			for i := range n {
				id := uint64(i * 4)
				c.streamPriorities[id] = StreamPriority{Urgency: uint8(i % 8)}
				c.pending = append(c.pending, streamQueue(id)...)
			}
			input := append([]queuedFrame(nil), c.pending...)
			b.ReportAllocs()
			for b.Loop() {
				copy(c.pending, input)
				c.orderPrefixLocked()
			}
		})
	}
}

func TestBusyWriterDoesNotStarveTimers(t *testing.T) {
	s := NewScheduler()
	defer s.Stop()
	a, b := bareConnectionForCloseTest(), bareConnectionForCloseTest()
	s.Attach(a, "timer")
	s.Next(time.Now())
	a.pacingDue = time.Now().Add(-time.Millisecond)
	s.Rearm(a)
	s.Attach(b, "busy")
	if first, _, _ := s.Next(time.Now()); first != a {
		t.Fatal("expired alarm starved by a later write")
	}
	b.state = StateDraining
	b.closeDeadline = time.Now().Add(time.Hour)
	b.more = true
	s.Next(time.Now())
	s.Rearm(b)
	if got, _, timer := s.Next(time.Now()); got != nil || timer == nil {
		t.Fatal("stale write budget spins during draining")
	}
	s.Detach(a)
	s.Detach(b)
	if len(s.queue) != 0 {
		t.Fatal("leaked jobs")
	}
}

func TestEarlierDeadlineWakesSleepingScheduler(t *testing.T) {
	s := NewScheduler()
	defer s.Stop()
	c := bareConnectionForCloseTest()
	s.Attach(c, "peer")
	defer s.Detach(c)
	now := time.Now()
	if got, _, _ := s.Next(now); got != c {
		t.Fatal("missing initial work")
	}
	c.pacingDue = now.Add(time.Hour)
	s.Rearm(c)
	if got, _, timer := s.Next(now); got != nil || timer == nil {
		t.Fatal("expected timer")
	}
	c.pacingDue = now.Add(time.Minute)
	s.Rearm(c)
	select {
	case <-s.Wake():
	default:
		t.Fatal("did not wake for earlier alarm")
	}
	if got, _, _ := s.Next(c.pacingDue); got != c {
		t.Fatal("missed earlier deadline")
	}
}

func TestComposePreservesPriorityBoundary(t *testing.T) {
	c := resetConnection()
	c.cfg.MaxDatagramSize = 1200
	c.state, c.handshakeConfirmed = StateEstablished, true
	c.streamPriorities = map[uint64]StreamPriority{0: {Urgency: 0}, 4: {Urgency: 6}, 8: {Urgency: 1, Incremental: true}}
	for _, id := range []uint64{0, 4, 8} {
		s, e := c.streamManager.Open(id, true, true)
		if e != nil {
			t.Fatal(e)
		}
		if _, _, e = s.Write([]byte{1}); e != nil {
			t.Fatal(e)
		}
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.StreamFrame{StreamID: id, Length: true, Data: []byte{1}}})
	}
	var scratch [12]wire.Frame
	if _, n, _ := c.composeLocked(0, c.orderPrefixLocked(), scratch[:0]); n != 1 {
		t.Fatalf("bypassed incremental stream, packed %d", n)
	}
	c.pending = insertQueuedFrame(c.pending, 1, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxDataFrame{Maximum: wire.MaxVarInt}})
	if _, n, _ := c.composeLocked(0, c.orderPrefixLocked(), scratch[:0]); n != 2 {
		t.Fatalf("crossed control boundary, packed %d", n)
	}
}

func TestReadyJobDoesNotWaitForStaleClock(t *testing.T) {
	s := NewScheduler()
	defer s.Stop()
	c := bareConnectionForCloseTest()
	// Simulate the consumer sampling now before a producer gets the lock.
	earlier := time.Now().Add(-time.Second)
	s.Attach(c, "woken")
	defer s.Detach(c)
	if got, key, alarm := s.Next(earlier); got != c || key != "woken" || alarm != nil {
		t.Fatal("ready work was delayed by a stale clock sample")
	}
	c.pacingDue = time.Now().Add(time.Hour)
	s.Rearm(c)
	if got, _, alarm := s.Next(time.Now()); got != nil || alarm == nil {
		t.Fatal("a future pacing deadline ran before it was due")
	}
}
