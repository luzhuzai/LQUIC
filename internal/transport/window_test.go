package transport

import (
	"testing"
	"time"
)

func TestWindowGrowthRequiresConsumption(t *testing.T) {
	for _, quarter := range []bool{true, false} {
		var w receiveWindow
		now := time.Unix(10, 0)
		limit := uint64(1024)
		used := uint64(0)
		step := uint64(512)
		if quarter {
			step = 256
		}
		grant := func(reading bool) uint64 {
			limit = w.advance(now, 100*time.Millisecond, limit, used, 1024, 3072, quarter, reading)
			return limit
		}
		used = step - 1
		if grant(true) != 1024 {
			t.Fatal("premature credit")
		}
		used++
		if grant(true) != used+1024 {
			t.Fatal("first sample", limit)
		}
		used += step
		now = now.Add(30 * time.Millisecond)
		if grant(true) != used+2048 {
			t.Fatal("no growth", limit)
		}
		used += step * 2
		now = now.Add(30 * time.Millisecond)
		if grant(true) != used+3072 {
			t.Fatal("buffer cap", limit)
		}
		used += step * 3
		now = now.Add(time.Second)
		if grant(true) != used+3072 {
			t.Fatal("window shrank")
		}
	}
	var w receiveWindow
	now := time.Now()
	for i, read := range []bool{true, false, true, true} {
		used := uint64(i+1) * 512
		if i == 3 {
			now = now.Add(time.Second)
		}
		if got := w.advance(now, time.Millisecond, used+512, used, 1024, 4096, false, read); got != used+1024 {
			t.Fatal("grew on discard or slow reads", i, got)
		}
		now = now.Add(time.Microsecond)
	}
}
