package recovery

import (
	"testing"
	"time"
)

func TestLossHistorySlotReuse(t *testing.T) {
	c := New(1200, 0)
	c.updateRTT(time.Millisecond, 0, false)
	next := func() SentPacket {
		p := SentPacket{SentAt: epoch.Add(time.Duration(c.historySeq) * time.Millisecond), AckEliciting: true}
		c.track(&p)
		return p
	}
	lose := func(p SentPacket) { c.checkPersistentCongestion([]SentPacket{p}, epoch.Add(time.Hour)) }
	old := next()
	lose(old)
	if len(c.lossTimes) != 1 {
		t.Fatal("loss timestamp missing")
	}
	for range historyLimit - 1 {
		next()
	}
	fresh := next()
	if len(c.lossTimes) != 0 || c.tracked(old.historyID) {
		t.Fatal("overwritten loss still visible")
	}
	lose(old)
	c.noteDelivery(old.historyID)
	if c.history.get(fresh.historyID) != historyPending || len(c.lossTimes) != 0 {
		t.Fatal("expired event changed the new packet")
	}
	lose(fresh)
	c.noteDelivery(fresh.historyID)
	lose(fresh)
	if c.history.get(fresh.historyID) != historyDelivered || len(c.lossTimes) != 0 {
		t.Fatal("acknowledged loss retained")
	}
	lose(next())
	c.ResetPath(epoch.Add(time.Hour))
	if c.lossTimes != nil || c.history != nil {
		t.Fatal("old loss retained on migration")
	}
}

func TestHistoryWordBoundaries(t *testing.T) {
	var h packetHistory
	for id := uint64(1); id <= historyLimit; id++ {
		h.set(id, historyEvent(id%3))
	}
	for id := uint64(1); id <= historyLimit; id++ {
		if got := h.get(id); got != historyEvent(id%3) {
			t.Fatalf("slot %d: %d", id, got)
		}
		h.set(id+historyLimit, historyPending)
	}
	if h != (packetHistory{}) {
		t.Fatal("wrapped slot not cleared")
	}
}
