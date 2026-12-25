package packetbuf

import (
	"sync"
	"time"
)

// A local magazine keeps short bursts out of the shared free list. A
// sync.Pool entry is private only between Get and Put. It may migrate
// between Ps or disappear at any GC. No live packet enters either cache.
const transfer = 16
const samplePeriod = 500 * time.Millisecond

type magazine[T any] struct {
	slots [2 * transfer]*T
	n     int
}

type blockCache[T any] struct {
	local  sync.Pool
	shared spareBlocks[T]
}

func newBlockCache[T any](limit int) *blockCache[T] {
	c := new(blockCache[T])
	c.local.New = func() any { return new(magazine[T]) }
	c.shared.limit = limit
	return c
}

func (c *blockCache[T]) get() *T {
	m := c.local.Get().(*magazine[T])
	if m.n == 0 {
		c.shared.take(m)
		if m.n == 0 {
			c.local.Put(m)
			return new(T)
		}
	}
	m.n--
	b := m.slots[m.n]
	m.slots[m.n] = nil
	c.local.Put(m)
	return b
}

func (c *blockCache[T]) put(b *T) {
	m := c.local.Get().(*magazine[T])
	if m.n == len(m.slots) {
		c.shared.give(m)
	}
	m.slots[m.n] = b
	m.n++
	c.local.Put(m)
}

// low is the fewest free blocks observed in the most recent interval.
// Only blocks that remained unused for a whole interval are eligible for
// trimming. Track that count rather than interpreting ACK rate as demand.
type spareBlocks[T any] struct {
	mu         sync.Mutex
	blocks     []*T
	limit, low int
	timer      *time.Timer
}

func (s *spareBlocks[T]) take(m *magazine[T]) {
	s.mu.Lock()
	n := len(s.blocks)
	if n != 0 {
		src := s.blocks[n-transfer:]
		copy(m.slots[:], src)
		m.n = transfer
		clear(src)
		s.blocks = s.blocks[:n-transfer]
		s.low = min(s.low, n-transfer)
	}
	s.mu.Unlock()
}

func (s *spareBlocks[T]) give(m *magazine[T]) {
	s.mu.Lock()
	m.n -= transfer
	src := m.slots[m.n:]
	if len(s.blocks)+transfer <= s.limit {
		s.blocks = append(s.blocks, src...)
		if s.timer == nil {
			s.timer = time.AfterFunc(samplePeriod, s.sample)
		}
	}
	clear(src)
	s.mu.Unlock()
}

func (s *spareBlocks[T]) sample() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.trim()
	if len(s.blocks) == 0 {
		s.timer = nil
		return
	}
	s.timer.Reset(samplePeriod)
}

func (s *spareBlocks[T]) trim() {
	n := len(s.blocks)
	if s.low > 0 {
		// Leave one refill of slack on a busy path. A fully idle cache
		// can disappear in one pass without polling an idle connection.
		drop := s.low
		if drop != n {
			drop -= transfer
		}
		// take and give both use the tail. Preserve recently returned blocks.
		copy(s.blocks, s.blocks[drop:])
		clear(s.blocks[n-drop:])
		s.blocks = s.blocks[:n-drop]
	}
	s.low = len(s.blocks)
	if s.low == 0 {
		s.blocks = nil
	}
}
