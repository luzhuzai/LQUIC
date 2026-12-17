package transport

import (
	"math/rand/v2"
	"testing"
)

func TestClosedStreamFIFOAcrossRuns(t *testing.T) {
	rng := rand.New(rand.NewPCG(5932, 47))
	var history retiredStreams
	var expected []closedStream
	next := [4]uint64{0, 1, 2, 3}
	for step := 0; step < maxClosedStreams*12; {
		kind := rng.IntN(4)
		size := rng.Uint64() >> 2
		n := 1 + rng.IntN(22)
		switch {
		case step == 0:
			n, size = maxClosedStreams+17, (1<<62)-1
		case step > 4*maxClosedStreams && step < 6*maxClosedStreams:
			n = 1 // force a wrapped ring with mixed runs to grow
		}
		for range n {
			id := next[kind]
			next[kind] += 4
			old, evicted := history.add(id, size)
			if evicted != (len(expected) == maxClosedStreams) {
				t.Fatalf("step %d, eviction = %v", step, evicted)
			}
			if evicted {
				if old != expected[0].id || !history.contains(old) {
					t.Fatalf("step %d, evicted %d, want %d", step, old, expected[0].id)
				}
				if _, ok := history.finalSize(old); ok {
					t.Fatalf("step %d, evicted stream %d retained its size", step, old)
				}
				expected = expected[1:]
			}
			expected = append(expected, closedStream{id, size})
			if history.count != len(expected) || history.used > history.count || len(history.recent) > maxClosedStreams {
				t.Fatalf("step %d, count %d, used %d, capacity %d", step, history.count, history.used, len(history.recent))
			}
			if step%257 == 0 {
				for _, e := range expected {
					if got, ok := history.finalSize(e.id); !ok || got != e.final {
						t.Fatalf("step %d, stream %d, size %d, %v, want %d", step, e.id, got, ok, e.final)
					}
				}
			}
			step++
		}
	}
}

func TestRetiredStreamRunDoesNotIncludeOtherTypes(t *testing.T) {
	var r retiredStreams
	for id := uint64(1<<62 - 16); id < 1<<62; id += 4 {
		r.add(id, 1<<62-1)
	}
	if len(r.recent) != 2 {
		t.Fatal("uniform run did not compress")
	}
	for id := uint64(1<<62 - 17); id < 1<<62; id++ {
		size, found := r.finalSize(id)
		if found != (id&3 == 0) || found && size != 1<<62-1 {
			t.Fatal(id, size, found)
		}
	}
}
