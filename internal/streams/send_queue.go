package streams

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// PayloadBudget publishes conservative and route-specific sizes in one
// atomic word. Both sizes exclude the stream ID. A zero route disables
// packing beyond the conservative size, e.g. while validating a path.
type PayloadBudget uint32

// NewPayloadBudget disables writes for unrepresentable limits. In particular,
// a negative fixed size must never turn into a large route allowance.
func NewPayloadBudget(base, route int) PayloadBudget {
	if base <= 0 || base > 0xffff || route < 0 || route > 0xffff {
		return 0
	}
	return PayloadBudget(base) | PayloadBudget(route)<<16
}

// ForStream takes the block-class limit after accounting for the real ID.
// Wider stream IDs can spend the same spare block bytes as shorter IDs
// when the short-header route has room for both.
func (p PayloadBudget) ForStream(id uint64) int {
	width := wire.VarIntLen(id)
	n := int(uint16(p)) - width
	if route := int(p >> 16); route > 0 {
		return min(route-width, wire.StreamBlockRoom(n))
	}
	return n
}

// SendQueue joins many producers to one connection engine. Writers own the
// stream lock while reserving credit and copying. Only an empty -> nonempty
// transition takes the ready-list lock. No writer calls into the connection
// with either lock held. The engine detaches the list before touching streams.
type SendQueue struct {
	mu           sync.Mutex
	ready, spare []*Stream
	wake         func()
	since        time.Time
	timing       bool
	deferredWake bool // only the sole ready stream may defer the first wake
	onQueue      func(uint64, int, time.Duration)

	tracing     atomic.Bool
	waiting     atomic.Bool
	payload     atomic.Uint32 // zero until 1-RTT keys and the engine are available
	occupied    atomic.Int32  // reserved, buffered and pending frames
	limit       atomic.Int32
	transferred int // engine only, already counted towards occupied
}

// Start and Stop are serialized by the connection engine. wake may take
// the scheduler lock but must never take the connection lock.
func (q *SendQueue) Start(limit, payload int, timing bool, wake func(), onQueue func(uint64, int, time.Duration)) {
	q.StartWithBudget(limit, NewPayloadBudget(payload, 0), timing, wake, onQueue)
}

// StartWithBudget enables route-aware packet sizing for managed streams.
// Start remains available to consumers using a fixed payload limit.
func (q *SendQueue) StartWithBudget(limit int, payload PayloadBudget, timing bool, wake func(), onQueue func(uint64, int, time.Duration)) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.limit.Store(int32(limit))
	q.timing, q.wake, q.onQueue = timing, wake, onQueue
	q.tracing.Store(onQueue != nil)
	q.UpdateBudget(payload)
}

func (q *SendQueue) Stop() {
	q.mu.Lock()
	q.payload.Store(0)
	q.wake = nil
	q.deferredWake = false
	q.mu.Unlock()
}

// UpdatePayload switches to a fixed payload limit without route expansion.
func (q *SendQueue) UpdatePayload(payload int) {
	q.UpdateBudget(NewPayloadBudget(payload, 0))
}

// UpdateBudget atomically replaces both limits for the next reservation.
func (q *SendQueue) UpdateBudget(payload PayloadBudget) {
	if q.payload.Load() != uint32(payload) {
		q.payload.Store(uint32(payload))
	}
}
func (q *SendQueue) Enabled() bool { return q.payload.Load() > 0 }

// SetPending reconciles queue slots after composition, including losses,
// control frames, MTU splits, obsolete frames and reliable reset trimming.
func (q *SendQueue) SetPending(n int) {
	if delta := n - q.transferred; delta != 0 {
		q.occupied.Add(int32(delta))
		q.transferred = n
	}
}

// UpdateLimit changes admission for future reservations. The engine
// signals blocked writers after a flush, including when the limit grows.
// Already admitted frames retain their slots until they leave the queue.
func (q *SendQueue) UpdateLimit(n int) {
	if q.limit.Load() != int32(n) {
		q.limit.Store(int32(n))
	}
}

func (q *SendQueue) reserve(want int) int {
	for {
		used := q.occupied.Load()
		n := min(want, int(q.limit.Load())-int(used))
		if n <= 0 {
			q.waiting.Store(true)
			if q.occupied.Load() >= q.limit.Load() {
				return 0
			}
			continue
		}
		if q.occupied.CompareAndSwap(used, used+int32(n)) {
			return n
		}
	}
}

// Reservations can fill the queue before any writer publishes a stream.
// If credit or a deadline rejects the write, there may be no ready job
// to wake a competing writer. Never wait for a future packet to do so.
func (q *SendQueue) rollback(slots int) {
	used := int(q.occupied.Add(-int32(slots)))
	limit := int(q.limit.Load())
	if used < limit && used+slots >= limit && q.waiting.Swap(false) {
		q.mu.Lock()
		if q.wake != nil {
			q.wake()
		}
		q.mu.Unlock()
	}
}

var ErrSendQueueFull = errors.New("QUIC stream send queue is full")

// WriteOptions applies to one submission only. Immutable may only be set
// for a snapshot or immutable resource that stays read-only through recovery.
type WriteOptions struct {
	Final     bool
	Immutable bool
	Chunk     *wire.SendChunk
}

// BufferWrite copies caller-owned data before returning.
func (s *Stream) BufferWrite(q *SendQueue, p []byte, fin bool, waited time.Duration) (int, error) {
	return s.Buffer(q, p, WriteOptions{Final: fin}, waited)
}

// Buffer admits at most one bounded burst. Existing tail room costs
// no new slot. A standalone FIN can still be submitted at zero credit.
func (s *Stream) Buffer(q *SendQueue, p []byte, opts WriteOptions, waited time.Duration) (n int, err error) {
	return s.BufferWithClaim(q, p, opts, waited, nil)
}

// BufferWithClaim can delegate the first wake to a caller with a
// complete one-frame write. If *claim is set and dispatch fails, the
// caller must call q.Wake. No endpoint code runs under either lock.
func (s *Stream) BufferWithClaim(q *SendQueue, p []byte, opts WriteOptions, waited time.Duration, claim *bool) (n int, err error) {
	fin := opts.Final
	s.mu.Lock()
	defer s.mu.Unlock()
	size := PayloadBudget(q.payload.Load()).ForStream(s.id)
	if size <= 0 {
		return 0, ErrStreamClosed
	}
	// Terminal state wins over queue backpressure, including a second
	// Write after FIN while all slots are occupied by the first one.
	if err := s.checkWriteLocked(len(p)); err != nil {
		return 0, err
	}
	queued := len(s.sending)
	room := 0
	if queued > 0 {
		room = max(0, size-len(s.sending[queued-1].Data))
	}
	requested := len(p)
	slots := 0
	if requested > room {
		slots = q.reserve(min(16, 1+(requested-room-1)/size))
		p = p[:min(requested, room+size*slots)]
		if len(p) == 0 {
			return 0, ErrSendQueueFull
		}
	}
	off, n, err := s.reserveWriteLocked(len(p), fin && len(p) == requested)
	if err != nil || (n == 0 && !fin) {
		if slots > 0 {
			q.rollback(slots)
		}
		return 0, err
	}
	needed := 0
	if n > room {
		needed = 1 + (n-room-1)/size
	}
	if n == 0 && queued == 0 {
		needed = 1
	}
	if needed < slots {
		q.rollback(slots - needed)
	} else if needed > slots {
		q.occupied.Add(1) // standalone FIN
	}

	data := p[:n]
	if room > 0 && len(data) > 0 {
		k := min(room, len(data))
		s.sending[queued-1].ExtendOwned(data[:k])
		off += uint64(k)
		data = data[k:]
	}
	if cap(s.sending) < queued+needed {
		next := acquireFrames(max(queued+needed, 2*queued))
		copy(next[:queued], s.sending)
		releaseFrames(s.sending)
		s.sending = next[:queued]
	}
	for remaining := needed; remaining > 0; {
		k := min(size, len(data))
		frame := wire.StreamFrame{StreamID: s.id, Offset: off, Length: true}
		copies := 1
		if opts.Immutable || opts.Chunk != nil {
			// Preserve the immutable prefix. ExtendOwned makes a private
			// copy if a future write fills a partially occupied tail.
			frame.Data = data[:k:k]
		} else {
			copies = frame.OwnPrefix(data, k)
		}
		// Shared bytes still consume one queue slot and one independent
		// retransmission obligation per frame.
		for range copies {
			s.sending = append(s.sending, frame)
			frame.Offset += uint64(k)
		}
		remaining -= copies
		off = frame.Offset
		data = data[k*copies:]
	}
	if opts.Chunk != nil && needed > 0 {
		// No fragment is visible to the engine until s.mu is released.
		opts.Chunk.Bind(s.sending[queued:])
	}
	if fin && n == requested {
		s.sending[len(s.sending)-1].Fin = true
	}
	if queued == 0 {
		q.mu.Lock()
		if q.wake == nil {
			// Shutdown won the race with publication.
			q.mu.Unlock()
			q.occupied.Add(-int32(needed))
			for i := range s.sending {
				s.sending[i].ReleaseData()
			}
			releaseFrames(s.sending)
			s.sending = nil
			return n, ErrStreamClosed
		}
		q.ready = append(q.ready, s)
		depth := len(q.ready)
		if q.onQueue != nil {
			q.onQueue(s.id, depth, waited)
		}
		if depth == 1 {
			if q.timing {
				q.since = time.Now()
			}
			if claim != nil && fin && n == requested && off == uint64(n) && needed == 1 && q.occupied.Load() == 1 {
				q.deferredWake = true
				*claim = true
			} else {
				q.wake()
			}
		} else if q.deferredWake {
			// The first writer may be descheduled before dispatch. A
			// second publication ends its exclusive turn immediately.
			q.deferredWake = false
			q.wake()
		}
		q.mu.Unlock()
	} else if q.tracing.Load() {
		q.mu.Lock()
		if q.onQueue != nil {
			q.onQueue(s.id, len(q.ready), waited)
		}
		q.mu.Unlock()
	}
	return n, nil
}

// Drain transfers ownership of each frame to the engine. A concurrent
// append either joins this pass under s.mu or schedules the next pass.
func (q *SendQueue) Drain(emit func(wire.StreamFrame)) (depth int, since time.Time) {
	return q.DrainIfAlone(nil, emit)
}

// DrainIfAlone with a non-nil owner accepts only the same complete
// one-frame submission that deferred the wake. Check and detach under
// one lock. Any later publication starts a new turn with its own wake.
func (q *SendQueue) DrainIfAlone(owner *Stream, emit func(wire.StreamFrame)) (depth int, since time.Time) {
	if owner != nil {
		if !q.mu.TryLock() {
			return 0, time.Time{}
		}
	} else {
		q.mu.Lock()
	}
	work := q.ready
	if len(work) == 0 || owner != nil && (len(work) != 1 || work[0] != owner) {
		q.mu.Unlock()
		return 0, time.Time{}
	}
	since = q.since
	q.deferredWake = false
	q.ready, q.spare = q.spare, nil
	q.mu.Unlock()
	for _, s := range work {
		s.mu.Lock()
		q.transferred += len(s.sending)
		for _, f := range s.sending {
			emit(f)
		}
		if s.sendClosed || cap(s.sending) > 32 {
			releaseFrames(s.sending)
			s.sending = nil
		} else {
			clear(s.sending)
			s.sending = s.sending[:0]
		}
		s.mu.Unlock()
	}
	clear(work)
	q.spare = work[:0]
	return len(work), since
}

// Keep descriptor storage lazy even for read-only streams. Recycle the
// common single-frame and bulk sizes independently of the payload blocks
// owned by recovery. Multiple 16-frame admissions before one drain grow
// geometrically. Bound pooled arrays to 128 frames, even on very long paths.
var singleFrames = sync.Pool{New: func() any { return new([1]wire.StreamFrame) }}
var bulkFrames = sync.Pool{New: func() any { return new([16]wire.StreamFrame) }}

var frames32 = sync.Pool{New: func() any { return new([32]wire.StreamFrame) }}
var frames64 = sync.Pool{New: func() any { return new([64]wire.StreamFrame) }}
var frames128 = sync.Pool{New: func() any { return new([128]wire.StreamFrame) }}

func acquireFrames(n int) []wire.StreamFrame {
	switch {
	case n == 1:
		return singleFrames.Get().(*[1]wire.StreamFrame)[:]
	case n <= 16:
		return bulkFrames.Get().(*[16]wire.StreamFrame)[:]
	case n <= 32:
		return frames32.Get().(*[32]wire.StreamFrame)[:]
	case n <= 64:
		return frames64.Get().(*[64]wire.StreamFrame)[:]
	case n <= 128:
		return frames128.Get().(*[128]wire.StreamFrame)[:]
	default:
		return make([]wire.StreamFrame, n)
	}
}

func releaseFrames(frames []wire.StreamFrame) {
	switch cap(frames) {
	case 1:
		clear(frames)
		singleFrames.Put((*[1]wire.StreamFrame)(frames[:1]))
	case 16:
		clear(frames)
		bulkFrames.Put((*[16]wire.StreamFrame)(frames[:16]))
	case 32:
		clear(frames)
		frames32.Put((*[32]wire.StreamFrame)(frames[:32]))
	case 64:
		clear(frames)
		frames64.Put((*[64]wire.StreamFrame)(frames[:64]))
	case 128:
		clear(frames)
		frames128.Put((*[128]wire.StreamFrame)(frames[:128]))
	}
}

// Wake returns the deferred notification to the current owner, unless
// the queue was already drained or stopped in the meantime.
func (q *SendQueue) Wake(owner *Stream) {
	q.mu.Lock()
	if q.deferredWake && q.ready[0] == owner {
		q.deferredWake = false
		q.wake()
	}
	q.mu.Unlock()
}
