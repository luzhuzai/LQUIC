package transport

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func streamQueue(ids ...uint64) []queuedFrame {
	frames := make([]queuedFrame, len(ids))
	for i, id := range ids {
		frames[i] = queuedFrame{level: tlsquic.LevelApplication, frame: wire.StreamFrame{StreamID: id}}
	}
	return frames
}

func streamIDAt(t *testing.T, c *Connection, index int) uint64 {
	t.Helper()
	frame, ok := c.pending[index].frame.(wire.StreamFrame)
	if !ok {
		t.Fatalf("frame at %d has type %T", index, c.pending[index].frame)
	}
	return frame.StreamID
}

func TestPrioritySchedulerChoosesLowestUrgency(t *testing.T) {
	c := &Connection{
		pending: streamQueue(0, 4, 8),
		streamPriorities: map[uint64]StreamPriority{
			0: {Urgency: 5},
			4: {Urgency: 0},
			8: {Urgency: 3},
		},
	}
	if got := streamIDAt(t, c, c.nextScheduledFrameIndex()); got != 4 {
		t.Fatalf("selected stream %d, want urgency-0 stream 4", got)
	}
}

func TestPrioritySchedulerFavorsNonIncrementalAtSameUrgency(t *testing.T) {
	c := &Connection{
		pending: streamQueue(4, 8),
		streamPriorities: map[uint64]StreamPriority{
			4: {Urgency: 2, Incremental: true},
			8: {Urgency: 2},
		},
	}
	if got := streamIDAt(t, c, c.nextScheduledFrameIndex()); got != 8 {
		t.Fatalf("selected stream %d, want non-incremental stream 8", got)
	}
}

func TestPrioritySchedulerRoundRobinsIncrementalStreams(t *testing.T) {
	c := &Connection{
		pending: streamQueue(4, 8),
		streamPriorities: map[uint64]StreamPriority{
			4: {Urgency: 1, Incremental: true},
			8: {Urgency: 1, Incremental: true},
		},
	}
	c.priorityCursor[1] = 4
	index := c.nextScheduledFrameIndex()
	if got := streamIDAt(t, c, index); got != 8 {
		t.Fatalf("first selected stream %d, want 8 after cursor 4", got)
	}
	c.noteScheduledFrame(c.pending[index])
	if got := streamIDAt(t, c, c.nextScheduledFrameIndex()); got != 4 {
		t.Fatalf("next selected stream %d, want 4 after cursor advances", got)
	}
}

func TestPrioritySchedulerKeepsControlFrameBoundary(t *testing.T) {
	c := &Connection{pending: []queuedFrame{
		{level: tlsquic.LevelApplication, frame: wire.StreamFrame{StreamID: 4}},
		{level: tlsquic.LevelApplication, frame: wire.PingFrame{}},
		{level: tlsquic.LevelApplication, frame: wire.StreamFrame{StreamID: 8}},
	}, streamPriorities: map[uint64]StreamPriority{8: {Urgency: 0}}}
	if got := streamIDAt(t, c, c.nextScheduledFrameIndex()); got != 4 {
		t.Fatalf("scheduler crossed a control-frame boundary to stream %d", got)
	}
}

func TestShortStreamKeepsBulkProgress(t *testing.T) {
	for _, test := range []struct {
		offset                 uint64
		fin, control, priority bool
		want                   uint64
	}{
		{0, true, false, false, 4},
		{1, true, false, false, 0},
		{0, false, false, false, 0},
		{0, true, true, false, 0},
		{0, true, false, true, 0},
	} {
		c := &Connection{pending: streamQueue(0, 0, 0, 4, 8)}
		c.pending[3].frame = wire.StreamFrame{StreamID: 4, Length: true, Fin: test.fin, Offset: test.offset, Data: []byte("x")}
		if test.control {
			c.pending[2].frame = wire.MaxDataFrame{Maximum: 256}
		}
		if test.priority {
			c.streamPriorities = map[uint64]StreamPriority{0: {Urgency: 0}}
		}
		c.orderPrefixLocked()
		if streamIDAt(t, c, 0) != 0 || streamIDAt(t, c, 1) != test.want || streamIDAt(t, c, 4) != 8 {
			t.Fatalf("unexpected order for %+v", test)
		}
	}
}
