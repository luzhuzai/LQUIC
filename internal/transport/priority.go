package transport

import (
	"errors"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// StreamPriority follows RFC 9218. Unset streams use the protocol defaults.
type StreamPriority struct {
	Urgency     uint8
	Incremental bool
}

var defaultStreamPriority = StreamPriority{Urgency: 3}

// SetStreamPriority changes the scheduling priority for an open stream.
func (c *Connection) SetStreamPriority(streamID uint64, urgency uint8, incremental bool) error {
	if urgency > 7 {
		return errors.New("transport: urgency must be in range 0..7")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.streamManager.Get(streamID); !ok {
		return errors.New("transport: stream is not open")
	}
	if c.streamPriorities == nil {
		c.streamPriorities = make(map[uint64]StreamPriority)
	}
	c.streamPriorities[streamID] = StreamPriority{Urgency: urgency, Incremental: incremental}
	return nil
}

// StreamPriority returns the configured priority, or RFC 9218's default.
func (c *Connection) StreamPriority(streamID uint64) StreamPriority {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streamPriorityLocked(streamID)
}

func (c *Connection) streamPriorityLocked(streamID uint64) StreamPriority {
	if p, ok := c.streamPriorities[streamID]; ok {
		return p
	}
	return defaultStreamPriority
}

// nextScheduledFrameIndex selects among adjacent application STREAM frames.
// Control frames and frames at other encryption levels retain their order.
func (c *Connection) nextScheduledFrameIndex() int {
	if len(c.streamPriorities) == 0 || len(c.pending) == 0 || c.pending[0].level != tlsquic.LevelApplication {
		return 0
	}
	if _, ok := c.pending[0].frame.(wire.StreamFrame); !ok {
		return 0
	}
	end := 1
	for end < len(c.pending) && c.pending[end].level == tlsquic.LevelApplication {
		if _, ok := c.pending[end].frame.(wire.StreamFrame); !ok {
			break
		}
		end++
	}
	best := 0
	bestPriority := StreamPriority{Urgency: 8}
	for i := 0; i < end; i++ {
		frame := c.pending[i].frame.(wire.StreamFrame)
		priority := c.streamPriorityLocked(frame.StreamID)
		if priority.Urgency < bestPriority.Urgency {
			best, bestPriority = i, priority
			continue
		}
		if priority.Urgency != bestPriority.Urgency {
			continue
		}
		// RFC 9218's non-incremental preference lets an endpoint finish a
		// currently available response before sharing the urgency level.
		if !priority.Incremental && bestPriority.Incremental {
			best, bestPriority = i, priority
			continue
		}
		if priority.Incremental && bestPriority.Incremental {
			last := c.priorityCursor[priority.Urgency]
			if (frame.StreamID > last && (c.pending[best].frame.(wire.StreamFrame)).StreamID <= last) ||
				(frame.StreamID > last && (c.pending[best].frame.(wire.StreamFrame)).StreamID > last && frame.StreamID < (c.pending[best].frame.(wire.StreamFrame)).StreamID) {
				best, bestPriority = i, priority
			}
		}
	}
	return best
}

func (c *Connection) noteScheduledFrame(frame queuedFrame) {
	stream, ok := frame.frame.(wire.StreamFrame)
	if !ok || !c.streamPriorityLocked(stream.StreamID).Incremental {
		return
	}
	priority := c.streamPriorityLocked(stream.StreamID)
	c.priorityCursor[priority.Urgency] = stream.StreamID
}

func insertQueuedFrame(queue []queuedFrame, index int, frame queuedFrame) []queuedFrame {
	if index < 0 || index > len(queue) {
		index = len(queue)
	}
	queue = append(queue, queuedFrame{})
	copy(queue[index+1:], queue[index:])
	queue[index] = frame
	return queue
}

// ClientStreamLimit returns the current cumulative client bidirectional
// stream credit, including grants after the transport handshake.
func (c *Connection) ClientStreamLimit() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Role == Client {
		return c.peerMaxStreamsBidi
	}
	return c.localMaxStreamsBidi
}

// StreamRetired reports whether a previously opened stream has been reclaimed.
func (c *Connection) StreamRetired(id uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.retiredStreams.contains(id)
}

// UpdateRequestPriority records an HTTP/3 control-stream update even if it
// overtakes the request's first STREAM frame. Never open a stream, grow the
// advertised credit, or recreate state for a reclaimed stream here.
func (c *Connection) UpdateRequestPriority(id uint64, priority StreamPriority) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Role != Server || id%4 != 0 || id/4 >= c.localMaxStreamsBidi || priority.Urgency > 7 {
		return false
	}
	if c.retiredStreams.contains(id) {
		return true
	}
	if c.streamPriorities == nil {
		c.streamPriorities = make(map[uint64]StreamPriority)
	}
	// A deliberately huge configured stream limit is not an invitation to
	// allocate an equally large priority table. Scheduling hints are optional.
	if _, updated := c.streamPriorities[id]; updated || len(c.streamPriorities) < 4096 {
		c.streamPriorities[id] = priority
	}
	return true
}

// SetInitialPriority applies the request header only if there was no newer
// control stream signal (RFC 9218 section 7).
func (s *Stream) SetInitialPriority(priority StreamPriority) {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	id := s.ID()
	if _, exists := c.streamPriorities[id]; exists || c.retiredStreams.contains(id) || priority.Urgency > 7 {
		return
	}
	if c.streamPriorities == nil {
		c.streamPriorities = make(map[uint64]StreamPriority)
	}
	c.streamPriorities[id] = priority
}

// orderPrefixLocked builds eight FIFO queues in a single scratch array
// for the current run of STREAM frames. A control or encryption boundary
// ends the run. Incremental streams require the live round-robin cursor.
func (c *Connection) orderPrefixLocked() int {
	if len(c.streamPriorities) == 0 {
		c.expediteShortStreamLocked()
		return len(c.pending)
	}
	var count [8]int
	n := 0
	sorted := true
	var last uint8
	for _, q := range c.pending {
		f, ok := q.frame.(wire.StreamFrame)
		if !ok || q.level != tlsquic.LevelApplication {
			break
		}
		p := c.streamPriorityLocked(f.StreamID)
		if p.Incremental {
			return 0
		}
		if p.Urgency < last {
			sorted = false
		}
		last = p.Urgency
		count[last]++
		n++
	}
	if sorted {
		return n
	}
	var cursor [8]int
	for i := 1; i < 8; i++ {
		cursor[i] = cursor[i-1] + count[i-1]
	}
	if cap(c.order) < n {
		c.order = make([]queuedFrame, n)
	}
	scratch := c.order[:n]
	for _, q := range c.pending[:n] {
		u := c.streamPriorityLocked(q.frame.(wire.StreamFrame).StreamID).Urgency
		scratch[cursor[u]] = q
		cursor[u]++
	}
	copy(c.pending, scratch)
	clear(scratch)
	return n
}

// A complete one-frame stream can otherwise sit behind an entire burst
// from a bulk writer. Keep the head first for forward progress and move
// at most one complete stream per scheduling pass. Explicit priorities,
// other encryption levels and control frames always retain their rules.
func (c *Connection) expediteShortStreamLocked() {
	if len(c.pending) < 3 {
		return
	}
	first := c.pending[0]
	head, ok := first.frame.(wire.StreamFrame)
	if !ok || first.level != tlsquic.LevelApplication || head.Fin {
		return
	}
	for i := 1; i < min(32, len(c.pending)); i++ {
		q := c.pending[i]
		f, ok := q.frame.(wire.StreamFrame)
		if !ok || q.level != tlsquic.LevelApplication {
			return
		}
		if f.StreamID == head.StreamID {
			continue
		}
		if i > 1 && f.Offset == 0 && f.Fin && f.Length {
			copy(c.pending[2:i+1], c.pending[1:i])
			c.pending[1] = q
		}
		return
	}
}
