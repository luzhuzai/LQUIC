package streams

import (
	"bytes"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestSendQueueReturnsReservations(t *testing.T) {
	var q SendQueue
	var wakes int
	q.Start(2, 65, false, func() { wakes++ }, nil)
	if q.reserve(2) != 2 || q.reserve(1) != 0 {
		t.Fatal("bad admission limit")
	}
	q.rollback(2)
	if wakes != 1 {
		t.Fatal("writers blocked on a reservation did not get a wake")
	}
	m := NewManager(Config{SendMaxData: 256, SendMaxStreamData: 256})
	s, _ := m.Open(0, true, true)
	if n, err := s.BufferWrite(&q, make([]byte, 129), true, 0); err != nil || n != 128 || s.SendClosed() {
		t.Fatal(n, err)
	}
	if n, err := s.BufferWrite(&q, []byte{1}, true, 0); n != 0 || !errors.Is(err, ErrSendQueueFull) {
		t.Fatal(n, err)
	}
	if _, err := s.BufferWrite(&q, nil, true, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := s.BufferWrite(&q, []byte{1}, false, 0); err != ErrStreamClosed {
		t.Fatal(err)
	}
	var count int
	depth, _ := q.Drain(func(f wire.StreamFrame) {
		count++
		if len(f.Data) != 64 || f.Fin != (count == 2) {
			t.Fatal(f)
		}
	})
	q.SetPending(1)
	if depth != 1 || count != 2 || wakes != 2 || q.occupied.Load() != 1 {
		t.Fatal(depth, count, wakes, q.occupied.Load())
	}
	q.SetPending(0)
	if q.occupied.Load() != 0 {
		t.Fatal("leaked admission slots")
	}
}

func TestSendQueueConcurrentDrain(t *testing.T) {
	const writers, repeats, block = 16, 100, 73
	m := NewManager(Config{SendMaxData: writers * repeats * block, SendMaxStreamData: repeats * block})
	var q SendQueue
	wake := make(chan struct{}, 1)
	q.Start(128, 1200, false, func() {
		select {
		case wake <- struct{}{}:
		default:
		}
	}, nil)
	var wg sync.WaitGroup
	// One stream per producer. With a maximum of seven buffered frames
	// per stream these writes fit even when the engine does not run.
	for i := range writers {
		s, err := m.Open(uint64(i), false, true)
		if err != nil {
			t.Fatal(err)
		}
		wg.Go(func() {
			for j := range repeats {
				p := bytes.Repeat([]byte{byte(i + j)}, block)
				n, err := s.BufferWrite(&q, p, j == repeats-1, 0)
				clear(p)
				if err != nil || n != block {
					t.Errorf("stream %d iteration %d: %d %v", i, j, n, err)
					return
				}
			}
		})
	}
	var offsets [writers]uint64
	var fin [writers]bool
	count := 0
	deadline := time.After(5 * time.Second)
	for count < writers {
		select {
		case <-wake:
		case <-deadline:
			t.Fatalf("lost publication: %v", offsets)
		}
		q.Drain(func(f wire.StreamFrame) {
			id := f.StreamID
			if fin[id] || offsets[id] != f.Offset {
				t.Fatal("duplicate or gap", id, f.Offset)
			}
			for _, v := range f.Data {
				if v != byte(id+offsets[id]/block) {
					t.Fatal("corrupted data", id, offsets[id])
				}
				offsets[id]++
			}
			if f.Fin {
				if offsets[id] != repeats*block {
					t.Fatal("premature FIN", id)
				}
				fin[id] = true
				count++
			}
			f.ReleaseData()
		})
		q.SetPending(0)
	}
	wg.Wait()
	if q.occupied.Load() != 0 {
		t.Fatal("queue not empty")
	}
}

func BenchmarkStreamBuffer(b *testing.B) {
	data := make([]byte, 1024)
	for _, chunks := range []int{1, 16} {
		name := "single"
		if chunks > 1 {
			name = "fragmented"
		}
		b.Run(name, func(b *testing.B) {
			m := NewManager(Config{SendMaxData: 1 << 60, SendMaxStreamData: 1 << 60})
			s, _ := m.Open(0, false, true)
			var q SendQueue
			q.Start(128, 1200, false, func() {}, nil)
			b.ReportAllocs()
			for b.Loop() {
				for range chunks {
					if _, err := s.BufferWrite(&q, data[:len(data)/chunks], false, 0); err != nil {
						b.Fatal(err)
					}
				}
				q.Drain(func(f wire.StreamFrame) { f.ReleaseData() })
				q.SetPending(0)
			}
		})
	}
}

func TestQueueLimitChangesPreserveReservations(t *testing.T) {
	var q SendQueue
	wakes := 0
	q.Start(8, 1200, false, func() { wakes++ }, nil)
	if q.reserve(8) != 8 {
		t.Fatal("initial admission")
	}
	q.UpdateLimit(3)
	q.rollback(5)
	if q.reserve(1) != 0 || q.occupied.Load() != 3 {
		t.Fatal("shrink lost reservations")
	}
	q.rollback(1)
	if wakes != 1 || q.reserve(4) != 1 {
		t.Fatal("writer could not resume", wakes)
	}
	q.UpdateLimit(6)
	if q.reserve(5) != 3 {
		t.Fatal("expanded capacity was not available")
	}
}

func BenchmarkStreamBulkDrain(b *testing.B) {
	data := make([]byte, 64<<10)
	m := NewManager(Config{SendMaxData: 1 << 60, SendMaxStreamData: 1 << 60})
	s, _ := m.Open(0, false, true)
	var q SendQueue
	q.Start(128, 1200, false, func() {}, nil)
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		for remaining := data; len(remaining) > 0; {
			n, err := s.BufferWrite(&q, remaining, false, 0)
			if err != nil || n == 0 {
				b.Fatalf("write %d: %v", n, err)
			}
			remaining = remaining[n:]
		}
		q.Drain(func(f wire.StreamFrame) { f.ReleaseData() })
		q.SetPending(0)
	}
}

func TestBulkFrameGrowthAndOwnership(t *testing.T) {
	m := NewManager(Config{SendMaxData: 1 << 30, SendMaxStreamData: 1 << 30})
	s, _ := m.Open(0, false, true)
	var q SendQueue
	q.Start(256, 1201, false, func() {}, nil)
	for _, count := range []int{16, 32, 33, 64, 65, 128, 129, 16} {
		for i := range count {
			p := make([]byte, 1200)
			p[0] = byte(i + 1)
			if n, err := s.BufferWrite(&q, p, false, 0); n != len(p) || err != nil {
				t.Fatalf("write %d: %d, %v", i, n, err)
			}
			p[0] = 0
		}
		seen := 0
		q.Drain(func(f wire.StreamFrame) {
			defer f.ReleaseData()
			seen++
			if len(f.Data) != 1200 || f.Data[0] != byte(seen) {
				t.Fatalf("frame %d/%d was lost or aliased", seen, count)
			}
		})
		q.SetPending(0)
		if seen != count || q.occupied.Load() != 0 {
			t.Fatalf("got %d of %d, occupied %d", seen, count, q.occupied.Load())
		}
	}
}

// The fixed-size API is reachable through exported stream types.
type fixedPayloadQueue interface {
	Start(limit, payload int, timing bool, wake func(), onQueue func(uint64, int, time.Duration))
	UpdatePayload(payload int)
}

func TestSendQueueFixedPayloadCompatibility(t *testing.T) {
	var q SendQueue
	var fixed fixedPayloadQueue = &q
	fixed.Start(1, 1300, false, func() {}, nil)
	defer q.Stop()
	m := NewManager(Config{SendMaxData: 8192, SendMaxStreamData: 8192})
	s, err := m.Open(16384, true, true)
	if err != nil {
		t.Fatal(err)
	}
	check := func(want int) {
		t.Helper()
		n, err := s.BufferWrite(&q, make([]byte, 1500), false, 0)
		if err != nil || n != want {
			t.Fatalf("wrote %d, %v, want %d", n, err, want)
		}
		q.Drain(func(f wire.StreamFrame) {
			if len(f.Data) != want {
				t.Errorf("frame size %d, want %d", len(f.Data), want)
			}
		})
		q.SetPending(0)
	}
	check(1296) // Four bytes for the stream ID.
	q.UpdateBudget(NewPayloadBudget(1398, 1432))
	check(1408) // Limited by the storage block.
	fixed.UpdatePayload(1300)
	check(1296)
	for _, size := range []int{0, -1, 65536, 65536 + 1300} {
		fixed.UpdatePayload(size)
		if q.Enabled() {
			t.Errorf("invalid fixed size %d enabled the queue", size)
		}
	}
	for _, route := range []int{-1, 65536, 65536 + 1432} {
		if got := NewPayloadBudget(1398, route); got != 0 {
			t.Errorf("invalid route size %d produced budget %#x", route, got)
		}
	}
}

func TestFrameBatchStorageDoesNotChangeAdmission(t *testing.T) {
	// A conservative 4096-byte path with a one-byte stream ID.
	const framePayload = 4041
	var q SendQueue
	q.Start(128, framePayload+1, false, func() {}, nil)
	m := NewManager(Config{SendMaxData: 1 << 20, SendMaxStreamData: 1 << 20})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte{0x79}, 64<<10)
	first, err := s.BufferWrite(&q, payload, true, 0)
	if err != nil || first != 16*framePayload || s.SendClosed() {
		t.Fatal("admission", first, err)
	}
	n, err := s.BufferWrite(&q, payload[first:], true, 0)
	if err != nil || first+n != len(payload) || !s.SendClosed() {
		t.Fatal("tail", n, err)
	}
	wantCap := firstBatchSlots
	if wantCap < 17 {
		wantCap = 32
	}
	if len(s.sending) != 17 || cap(s.sending) != wantCap {
		t.Fatal("descriptor slots", len(s.sending), cap(s.sending))
	}
	seen := 0
	q.Drain(func(f wire.StreamFrame) {
		defer f.ReleaseData()
		end := seen + len(f.Data)
		if int(f.Offset) != seen || f.Fin != (end == len(payload)) || !bytes.Equal(f.Data, payload[seen:end]) {
			t.Fatal("frame boundary", seen, end)
		}
		seen = end
	})
	q.SetPending(0)
	if seen != len(payload) || s.sending != nil || q.occupied.Load() != 0 {
		t.Fatal("incomplete drain", seen)
	}
}

func TestFrameBatchGrowth(t *testing.T) {
	var q SendQueue
	q.Start(128, 1201, false, func() {}, nil)
	m := NewManager(Config{SendMaxData: 1 << 20, SendMaxStreamData: 1 << 20})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 1200)
	for i := 0; i <= firstBatchSlots; i++ {
		if n, err := s.BufferWrite(&q, data, false, 0); err != nil || n != len(data) {
			t.Fatal(i, n, err)
		}
	}
	if cap(s.sending) != 32 {
		t.Fatal("skipped descriptor bucket", cap(s.sending))
	}
	q.Drain(func(f wire.StreamFrame) { f.ReleaseData() })
	q.SetPending(0)
	for _, f := range s.sending[:cap(s.sending)] {
		if f.Data != nil {
			t.Fatal("idle descriptors retained a payload")
		}
	}
}
