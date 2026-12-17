package transport

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func queuedStream(t *testing.T, grant uint64) (*Stream, *Scheduler) {
	t.Helper()
	st := deadlineStream(t)
	c := st.conn
	c.addressValidated = true
	c.closed = make(chan struct{})
	c.perf = new(PerformanceStats)
	c.streamManager.UpdateSendLimits(grant, grant)
	sched := NewScheduler()
	sched.Attach(c, "owner")
	t.Cleanup(func() {
		sched.Detach(c)
		sched.Stop()
	})
	sched.Next(time.Now())
	return st, sched
}

func TestManagedWritesIndependentAndCoalesced(t *testing.T) {
	a, sched := queuedStream(t, 1<<20)
	c := a.conn
	st, err := c.streamManager.Open(4, true, true)
	if err != nil {
		t.Fatal(err)
	}
	b := &Stream{c, st}
	if err = b.SetPriority(0, false); err != nil {
		t.Fatal(err)
	}
	// Hold the engine lock across writes to prove the hot path is independent.
	c.mu.Lock()
	done := make(chan error, 1)
	go func() {
		first := []byte("abc")
		_, err := a.Write(first)
		clear(first)
		if err == nil {
			_, err = b.WriteFinal([]byte("xyz"))
		}
		if err == nil {
			_, err = a.WriteFinal([]byte("def"))
		}
		done <- err
	}()
	select {
	case err = <-done:
		c.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		c.mu.Unlock()
		t.Fatal("unblocked streams waited for engine lock")
	}
	if len(c.pending) != 0 {
		t.Fatal("writer mutated engine pending list")
	}
	if ready, _, _ := sched.Next(time.Now()); ready != c {
		t.Fatal("first publication did not wake scheduler")
	}
	if ready, _, _ := sched.Next(time.Now()); ready != nil {
		t.Fatal("duplicate scheduling")
	}
	c.drainWritesLocked()
	if c.perf.ReadyHigh != 2 || len(c.pending) != 2 {
		t.Fatal(c.perf.ReadyHigh, len(c.pending))
	}
	c.orderPrefixLocked()
	for i, want := range []string{"xyz", "abcdef"} {
		f := c.pending[i].frame.(wire.StreamFrame)
		if !f.Fin || f.Offset != 0 || string(f.Data) != want || f.StreamID != uint64(4-4*i) {
			t.Fatalf("frame %d = %+v", i, f)
		}
	}
	if _, err = a.Write([]byte("late")); !errors.Is(err, streams.ErrStreamClosed) {
		t.Fatal(err)
	}
}

func TestManagedFINBurst(t *testing.T) {
	const burst = 2 * maxPending
	a, _ := queuedStream(t, 2+burst/2)
	c := a.conn
	open := func(id uint64) *Stream {
		st, err := c.streamManager.Open(id, true, true)
		if err != nil {
			t.Fatal(err)
		}
		return &Stream{c, st}
	}
	b := open(4)
	if err := b.SetPriority(0, false); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*Stream{a, b} {
		if _, err := s.Write([]byte{byte(s.ID())}); err != nil {
			t.Fatal(err)
		}
	}
	c.drainWritesLocked()
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.PingFrame{}})
	c.pending = c.pending[:len(c.pending):len(c.pending)] // force reallocation during the next drain
	c.writes.SetPending(len(c.pending))

	// Alternate empty streams with streams whose one byte has already
	// left pending. Neither has a frame to merge with. Exhaust the send
	// credit before closing the two streams that still have data queued.
	for i := range burst {
		s := open(uint64(8 + 4*i))
		if i%2 != 0 {
			if _, n, err := s.inner.WriteWithFIN([]byte{'x'}, false); n != 1 || err != nil {
				t.Fatal(n, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, s := range []*Stream{a, b} {
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Write([]byte{'x'}); !errors.Is(err, streams.ErrStreamClosed) {
			t.Fatalf("write after FIN: %v", err)
		}
	}
	c.drainWritesLocked()
	c.writes.SetPending(len(c.pending))
	if limit, _, used := c.streamManager.SendUsage(); used != limit || used != 2+burst/2 {
		t.Fatalf("send credit: used %d of %d", used, limit)
	}
	if len(c.pending) != burst+3 || c.orderPrefixLocked() != 2 || c.pending[2].frame != (wire.PingFrame{}) {
		t.Fatalf("lost FIN coalescing or control boundary: %d pending", len(c.pending))
	}
	for i, id := range []uint64{4, 0} {
		f := c.pending[i].frame.(wire.StreamFrame)
		if f.StreamID != id || !f.Fin || f.Offset != 0 || !bytes.Equal(f.Data, []byte{byte(id)}) {
			t.Fatalf("priority or merged final data at %d: %+v", i, f)
		}
		f.ReleaseData()
	}
	for i, q := range c.pending[3:] {
		f := q.frame.(wire.StreamFrame)
		if f.StreamID != uint64(8+4*i) || !f.Fin || f.Offset != uint64(i%2) || len(f.Data) != 0 {
			t.Fatalf("standalone FIN at %d: %+v", i, f)
		}
	}
}

func TestDirectFINOutsideMergeWindow(t *testing.T) {
	s := deadlineStream(t)
	c := s.conn
	if _, err := s.Write([]byte("abc")); err != nil {
		t.Fatal(err)
	}
	for range maxPending {
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.PingFrame{}})
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if len(c.pending) != maxPending+2 {
		t.Fatalf("expected a separate FIN beyond the lookup window, got %d frames", len(c.pending))
	}
	data := c.pending[0].frame.(wire.StreamFrame)
	defer data.ReleaseData()
	fin := c.pending[len(c.pending)-1].frame.(wire.StreamFrame)
	if data.Fin || string(data.Data) != "abc" || !fin.Fin || fin.Offset != 3 || fin.StreamID != s.ID() || len(fin.Data) != 0 {
		t.Fatalf("data %+v, FIN %+v", data, fin)
	}
}

func TestManagedQueueFullAndWake(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 1<<20)
		c := s.conn
		size := c.streamPayload(s.ID())
		data := bytes.Repeat([]byte("x"), size*maxPending)
		if n, err := s.Write(data); n != len(data) || err != nil {
			t.Fatal(n, err)
		}
		if n, err := TryWriteFinal(s, []byte("a")); n != 0 || err != nil {
			t.Fatal(n, err)
		}
		if err := s.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := s.WriteFinal([]byte("a")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) || s.inner.SendClosed() {
			t.Fatal(n, err)
		}
		_ = s.SetWriteDeadline(time.Time{})
		done := make(chan error, 1)
		go func() { _, err := s.WriteFinal([]byte("a")); done <- err }()
		synctest.Wait()
		if s.inner.SendOffset() != uint64(len(data)) || len(done) > 0 {
			t.Fatal("full queue consumed credit")
		}
		if p := c.Stats().Performance; p.QueueFull == 0 || p.FlowBlocked != 0 {
			t.Fatalf("queue full events = %d, flow control blocks = %d", p.QueueFull, p.FlowBlocked)
		}
		if err := c.RunDue(time.Now()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		c.drainWritesLocked()
		if got := c.Stats().Performance.QueueHigh; got != maxPending {
			t.Fatalf("peak pending frames = %d, want %d", got, maxPending)
		}
		last := c.pending[len(c.pending)-1].frame.(wire.StreamFrame)
		if !last.Fin || string(last.Data) != "a" || last.Offset != uint64(len(data)) || len(c.pending) > maxPending {
			t.Fatal(last)
		}
	})
}

func TestManagedPartialWriteResetAndDeadline(t *testing.T) {
	s, _ := queuedStream(t, 64)
	c := s.conn
	if n, err := c.SendStream(s.ID(), make([]byte, 100), true); n != 64 || err != nil || s.inner.SendClosed() {
		t.Fatal(n, err)
	}
	if len(c.pending) != 2 || c.pending[0].frame != (wire.DataBlockedFrame{Limit: 64}) || c.pending[1].frame != (wire.StreamDataBlockedFrame{StreamID: 0, Limit: 64}) {
		t.Fatal(c.pending)
	}
	_ = s.SetWriteDeadline(time.Now())
	if n, err := s.WriteFinal([]byte("x")); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	_ = s.SetWriteDeadline(time.Time{})
	if err := c.resetSendLocked(s.inner, 7, new(uint64(11))); err != nil {
		t.Fatal(err)
	}
	var kept int
	for _, q := range c.pending {
		if f, ok := q.frame.(wire.StreamFrame); ok {
			if f.Fin || len(f.Data) != 11 || f.Offset != 0 {
				t.Fatal(f)
			}
			kept++
		}
	}
	if kept != 1 || c.pending[len(c.pending)-1].frame != (wire.ResetStreamAtFrame{StreamID: 0, FinalSize: 64, ReliableSize: 11, ErrorCode: 7}) {
		t.Fatal(c.pending)
	}
	if _, err := s.WriteFinal([]byte("x")); !errors.Is(err, streams.ErrStreamClosed) {
		t.Fatal(err)
	}
}

func TestManagedFinalUnderCreditAndClose(t *testing.T) {
	s, _ := queuedStream(t, 64)
	c := s.conn
	payload := bytes.Repeat([]byte("y"), 100)
	n, err := TryWriteFinal(s, payload)
	if err != nil || n != 64 || s.inner.SendClosed() {
		t.Fatal(n, err)
	}
	c.streamManager.UpdateSendLimits(128, 128)
	if k, err := s.WriteFinal(payload[n:]); err != nil || k != 36 {
		t.Fatal(k, err)
	}
	c.drainWritesLocked()
	if len(c.pending) != 1 {
		t.Fatal(len(c.pending))
	}
	f := c.pending[0].frame.(wire.StreamFrame)
	if !f.Fin || !bytes.Equal(f.Data, payload) {
		t.Fatal(f)
	}
	c.enterDrainingLocked(time.Now())
	if c.writes.Enabled() || len(c.pending) != 0 {
		t.Fatal("queue remained active after close")
	}
}

func TestManagedBlockedWriteCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 64)
		done := make(chan error, 1)
		go func() {
			n, err := s.WriteFinal(make([]byte, 65))
			if n != 64 {
				t.Errorf("wrote %d", n)
			}
			done <- err
		}()
		synctest.Wait()
		if s.inner.SendClosed() || len(done) != 0 {
			t.Fatal("premature FIN")
		}
		if err := s.CancelWrite(42); err != nil {
			t.Fatal(err)
		}
		if err := <-done; !errors.Is(err, streams.ErrStreamClosed) {
			t.Fatal(err)
		}
	})
}

func TestTracePacketOwnership(t *testing.T) {
	var got []StreamEvent
	c := resetConnection()
	c.cfg.StreamTrace = func(e StreamEvent) { got = append(got, e) }
	frames := []wire.Frame{wire.PingFrame{}, wire.StreamFrame{StreamID: 4, Data: []byte("a")}, wire.StreamFrame{StreamID: 4, Fin: true}, wire.StreamFrame{StreamID: 8, Fin: true}}
	batch := make([]OutboundDatagram, 2)
	c.tracePacket(&batch[0], frames)
	c.tracePacket(&batch[1], frames[3:])
	if len(got) > 0 {
		t.Fatal("composition reported as a socket write")
	}
	c.tracePacingBlocked(frames)
	if len(got) != 2 || got[0].StreamID != 4 || got[1].StreamID != 8 {
		t.Fatal(got)
	}
	clear(frames)
	RecordDatagramsSent(batch[:1])
	if len(got) != 5 || got[2].EmptyFIN || !got[3].EmptyFIN || got[4].StreamID != 8 || got[4].At != got[2].At {
		t.Fatal(got)
	}
}
