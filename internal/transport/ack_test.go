package transport

import (
	"errors"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"testing"
	"time"
)

func TestBoundedAckIntervals(t *testing.T) {
	s := pnSpace{largest: -1}
	now := time.Now()
	for _, pn := range []uint64{4, 1, 0, 3, 2, 5} {
		if !s.record(pn, now) || s.record(pn, now) {
			t.Fatalf("bad duplicate detection %d", pn)
		}
	}
	if len(s.ranges) != 1 || s.ranges[0] != (wire.AckRange{Smallest: 0, Largest: 5}) {
		t.Fatal(s.ranges)
	}
	for pn := uint64(7); pn < 10000; pn += 2 {
		s.record(pn, now)
	}
	if len(s.ranges) > maxAckRanges || s.record(1, now) || s.record(7, now) {
		t.Fatal("replayed evicted packet")
	}
	s.scheduleAck(now, false, 20*time.Millisecond)
	if !s.ackDue.After(now) {
		t.Fatal("first in-order ACK not delayed")
	}
	s.scheduleAck(now, false, 20*time.Millisecond)
	if !s.ackDue.IsZero() {
		t.Fatal("second ACK not immediate")
	}
}

func TestVersionDowngradeRejected(t *testing.T) {
	c := Connection{cfg: ConnConfig{Role: Client, Version: wire.Version1, Versions: []wire.Version{wire.Version2, wire.Version1}, AfterVersionNegotiation: true}, originalVersion: wire.Version1}
	p := &VersionInformation{Chosen: wire.Version1, Available: []wire.Version{wire.Version2, wire.Version1}}
	if !errors.Is(c.processVersionLocked(p), ErrVersionNegotiation) {
		t.Fatal("accepted forged VN downgrade")
	}
	p.Available = []wire.Version{wire.Version1}
	if err := c.processVersionLocked(p); err != nil {
		t.Fatal(err)
	}
	c.originalVersion = wire.Version2
	if !errors.Is(c.processVersionLocked(nil), ErrVersionNegotiation) {
		t.Fatal("accepted missing version_information")
	}
}

func BenchmarkOrderedPacketRanges(b *testing.B) {
	s := pnSpace{largest: -1}
	now := time.Now()
	b.ReportAllocs()
	for b.Loop() {
		s.record(uint64(s.largest+1), now)
	}
}
