package transport

import (
	"slices"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestFeedbackRetainsReplayHistoryAndNewHoles(t *testing.T) {
	s := pnSpace{largest: -1}
	for _, n := range []uint64{0, 1, 5, 7} {
		s.record(n, time.Time{})
	}
	s.sentFeedback(0, 7)
	unchanged := slices.Clone(s.ranges)
	s.feedback.confirm([]wire.AckRange{{Smallest: 1, Largest: 100}})
	if !slices.Equal(s.feedback.advertise(s.ranges), unchanged) {
		t.Fatal("unsampled ACK retired a range")
	}
	s.feedback.confirm([]wire.AckRange{{Smallest: 0, Largest: 0}})
	if len(s.feedback.advertise(s.ranges)) != 1 {
		t.Fatal("confirmed intervals still advertised")
	}
	if !slices.Equal(s.ranges, unchanged) || s.record(1, time.Time{}) || s.record(5, time.Time{}) {
		t.Fatal("replay history lost")
	}
	if !s.record(10, time.Time{}) || !s.record(13, time.Time{}) || len(s.feedback.advertise(s.ranges)) != 2 {
		t.Fatal("new unconfirmed range discarded")
	}
	s.sentFeedback(36, 13)
	if !s.record(3, time.Time{}) {
		t.Fatal("late valid packet missing")
	}
	s.feedback.confirm([]wire.AckRange{{Smallest: 0, Largest: 100}})
	if !slices.Equal(s.feedback.advertise(s.ranges), s.ranges) {
		t.Fatal("stale ACK suppressed late packet")
	}
}

func TestFeedbackBoundedAcrossLossAndReordering(t *testing.T) {
	s := pnSpace{largest: -1}
	for i := range 4000 {
		pn := uint64(i * 2)
		s.record(pn, time.Time{})
		if i != 0 {
			s.sentFeedback(pn, pn)
		}
	}
	if s.floor == 0 || s.record(s.floor-1, time.Time{}) {
		t.Fatal("replay floor reset")
	}
	s.feedback.confirm([]wire.AckRange{{Smallest: 0, Largest: 63}})
	if len(s.feedback.advertise(s.ranges)) != maxAckRanges {
		t.Fatal("forgotten feedback applied")
	}
	s.feedback.confirm([]wire.AckRange{{Smallest: 7900, Largest: 7999}})
	before := s.feedback.confirmed
	if before == 0 || len(s.feedback.advertise(s.ranges)) == maxAckRanges {
		t.Fatal("no progress")
	}
	s.feedback.confirm([]wire.AckRange{{Smallest: 7850, Largest: 7899}})
	if s.feedback.confirmed != before {
		t.Fatal("older feedback moved the watermark backwards")
	}
	if n := testing.AllocsPerRun(1000, func() { s.sentFeedback(8100, 7998); s.feedback.advertise(s.ranges) }); n != 0 {
		t.Fatal(n)
	}
}
