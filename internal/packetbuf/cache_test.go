package packetbuf

import (
	"testing"
	"testing/synctest"
	"time"
)

func TestLowWaterTrim(t *testing.T) {
	var unused [6 * transfer]*int
	for i := range unused {
		unused[i] = new(int)
	}
	s := spareBlocks[int]{blocks: unused[:], limit: len(unused)}
	// The initial interval establishes a baseline.
	s.trim()
	if s.low != 6*transfer {
		t.Fatal("trimmed without observing the first interval")
	}
	var batch magazine[int]
	s.take(&batch)
	s.take(&magazine[int]{})
	if s.low != 4*transfer || batch.n != transfer {
		t.Fatal("incorrect low water mark")
	}
	// Supply a returned batch without creating a periodic timer.
	s.blocks = append(s.blocks, batch.slots[:transfer]...)
	s.trim()
	if len(s.blocks) != 2*transfer || s.low != len(s.blocks) {
		t.Fatalf("lost active refill margin: %d", s.low)
	}
	for i, b := range s.blocks[transfer:] {
		if b != batch.slots[i] {
			t.Fatal("lost recently returned refill")
		}
	}
	for _, b := range unused[2*transfer:] {
		if b != nil {
			t.Fatal("trim retained a block")
		}
	}
	s.trim()
	if s.blocks != nil || s.low != 0 {
		t.Fatal("idle capacity retained")
	}
}

func TestBoundedReturns(t *testing.T) {
	s := spareBlocks[int]{blocks: make([]*int, transfer), limit: transfer}
	var m magazine[int]
	m.n = len(m.slots)
	for i := range m.slots {
		m.slots[i] = new(int)
	}
	s.give(&m)
	if len(s.blocks) != s.limit || s.timer != nil || m.n != transfer {
		t.Fatal("retained overflow")
	}
	for _, b := range m.slots[m.n:] {
		if b != nil {
			t.Fatal("stale reference")
		}
	}
}

func TestOutputTargetUnusedCapacity(t *testing.T) {
	for _, n := range []int{38, 1200, 1472, PathSize, PathSize + 1, Size - 1, Size} {
		for range 128 {
			buf := OutputTarget(n)
			if len(buf) != 0 || cap(buf) < n {
				t.Fatalf("size %d: unexpected storage %d/%d", n, len(buf), cap(buf))
			}
			buf = buf[:cap(buf)]
			for _, v := range buf[n:] {
				if v != 0 {
					t.Fatalf("size %d: exposed a previous owner's bytes", n)
				}
			}
			for i := range buf {
				buf[i] = 0x55
			}
			if cap(buf) == PathSize {
				PutPath((*[PathSize]byte)(buf))
			} else {
				Put((*[Size]byte)(buf))
			}
		}
	}
}

func TestIdleCacheStopsSampling(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var m magazine[int]
		m.n = len(m.slots)
		for i := range m.slots {
			m.slots[i] = new(int)
		}
		s := spareBlocks[int]{limit: 2 * transfer}
		for range 2 {
			s.give(&m)
			time.Sleep(samplePeriod)
			synctest.Wait()
			s.mu.Lock()
			baseline := s.timer != nil && s.low == transfer && len(s.blocks) == transfer
			s.mu.Unlock()
			if !baseline {
				t.Fatal("failed to establish idle baseline")
			}
			time.Sleep(samplePeriod)
			synctest.Wait()
			s.mu.Lock()
			idle := s.timer == nil && s.low == 0 && s.blocks == nil
			s.mu.Unlock()
			if !idle {
				t.Fatal("did not release idle batch")
			}
			for i := transfer; i < len(m.slots); i++ {
				m.slots[i] = new(int)
			}
			m.n = len(m.slots)
		}
	})
}
