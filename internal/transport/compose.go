package transport

import (
	"errors"
	"time"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Return the delimited size and the saving when this is the last frame.
// Never spend a STREAM length field twice. As another frame is appended,
// the previous tail again needs its delimiter.
func packedLength(frame wire.Frame) (size, tailSaving int) {
	if f, ok := outgoingStream(frame); ok {
		if !f.Length {
			return -1, 0
		}
		length := wire.VarIntLen(uint64(len(f.Data)))
		n := 1 + wire.VarIntLen(f.StreamID) + length + len(f.Data)
		if f.Offset != 0 {
			n += wire.VarIntLen(f.Offset)
		}
		if len(f.Data) == 0 {
			length = 0
		}
		return n, length
	}
	switch f := frame.(type) {
	case wire.MaxStreamsFrame:
		return 1 + wire.VarIntLen(f.Maximum), 0
	case wire.MaxDataFrame:
		return 1 + wire.VarIntLen(f.Maximum), 0
	case wire.MaxStreamDataFrame:
		return 1 + wire.VarIntLen(f.StreamID) + wire.VarIntLen(f.Maximum), 0
	}
	return -1, 0
}

func (c *Connection) composeLocked(index, ordered int, frames []wire.Frame) ([]wire.Frame, int, bool) {
	q := c.pending[index]
	frames = append(frames, q.frame)
	n, saving := packedLength(q.frame)
	if n < 0 || c.mp != nil || c.paths.candidate != nil || c.state != StateEstablished || q.level != tlsquic.LevelApplication || !c.handshakeConfirmed {
		return frames, 1, false
	}
	ps := &c.spaces[2]
	left := c.packetLimit() - 1 - len(c.cfg.PeerConnID) - packetNumberLen(ps.next, c.largestAcked[2]) - 16 - n
	ack := false
	if ps.ackPending && left+saving >= 5 {
		a := c.ackFrameLocked(2)
		var b [64]byte
		if encoded, err := a.AppendTo(b[:0]); err == nil && len(encoded) <= left+saving {
			frames[0] = a
			frames = append(frames, q.frame)
			left -= len(encoded)
			ack = true
		}
	}
	count := 1
	if index != 0 {
		return frames, count, ack
	}
	for count < len(c.pending) && len(frames) < cap(frames) && left >= 2 {
		next := c.pending[count]
		if next.level != q.level {
			break
		}
		size, saving := packedLength(next.frame)
		if size < 0 || size-saving > left {
			break
		}
		if sf, ok := outgoingStream(next.frame); ok && len(c.streamPriorities) > 0 && count >= ordered {
			// A control frame ends the scheduled prefix. A different
			// stream may need to yield to an incremental competitor.
			prev, contiguous := outgoingStream(c.pending[count-1].frame)
			if !contiguous || prev.StreamID != sf.StreamID || c.streamPriorityLocked(prev.StreamID).Incremental {
				break
			}
		}
		if c.frameObsoleteLocked(next.frame) {
			break
		}
		frames = append(frames, next.frame)
		left -= size
		count++
	}
	return frames, count, ack
}

// sendTurnLocked budgets a sustained stream by bytes as well as packets.
// A 24 KiB turn splits a jumbo burst after only a few packets, leaving
// queued plaintext live across extra scheduler wakeups. Use one bulk
// turn on a confirmed jumbo path, still capped at one packet vector.
// The send loop checks time, congestion and pacing independently.
func (c *Connection) sendTurnLocked() (packets, budget int) {
	const shortTurn = bulkTurn / 2
	if len(c.pending) > shortTurn/largePayload {
		limit := c.packetLimit()
		switch {
		case limit == largePayload && c.bulkPending():
			return batchSlots, bulkTurn
		case limit <= ethernetPayload && len(c.pending) > batchSlots && c.bulkPending():
			return bulkSlots, bulkTurn
		}
	}
	return batchSlots, shortTurn
}

func (c *Connection) flushPendingLocked() error {
	if c.holdBulkLocked() {
		return nil
	}
	// Advance the head in O(1), compact once per batch. Splits may
	// reallocate pending, so keep the new backing array in that case.
	base := c.pending
	defer func() {
		if len(base) > 0 && len(c.pending) < len(base) && cap(c.pending) < cap(base) {
			n := copy(base, c.pending)
			clear(base[n:])
			c.pending = base[:n]
		}
	}()
	start := time.Now()
	if c.perf != nil && !c.queuedAt.IsZero() {
		c.perf.QueueDelay.record(start.Sub(c.queuedAt))
		c.queuedAt = time.Time{}
	}
	packets, budget := c.sendTurnLocked()
	sent, bytes, ordered := 0, 0, 0
	for len(c.pending) > 0 {
		if c.scheduler != nil && (sent >= packets || bytes >= budget || sent > 0 && time.Since(start) >= 150*time.Microsecond) {
			c.more = true
			return nil
		}
		if ordered <= 0 {
			ordered = c.orderPrefixLocked()
		}
		index := 0
		if ordered == 0 {
			index = c.nextScheduledFrameIndex()
		}
		if !c.handshakeConfirmed && c.pending[index].level != tlsquic.LevelInitial && c.pending[index].level != tlsquic.LevelHandshake {
			for i, q := range c.pending {
				if q.level == tlsquic.LevelHandshake || q.level == tlsquic.LevelInitial {
					index = i
					break
				}
			}
		}
		c.fitStreamLocked(index)
		q := c.pending[index]
		obsolete := c.frameObsoleteLocked(q.frame) || c.pathFrameObsoleteLocked(q.frame)
		if f, ok := q.frame.(wire.NewConnectionIDFrame); ok {
			_, active := c.cids.local[f.Sequence]
			obsolete = !active
		}
		count := 1
		if !obsolete {
			if c.keysWrite[q.level] == nil {
				return nil
			}
			// Avoid composing a packet that cannot possibly fit. This is a
			// lower bound only. The exact size check still runs on send.
			if c.mp == nil && c.addressValidated && c.handshakeConfirmed && q.level == tlsquic.LevelApplication {
				if f, ok := q.frame.(*flightStream); ok && len(f.Data) > 0 && !c.recovery.CanSend(len(f.Data)) {
					if c.perf != nil {
						c.perf.CongestionBlocked++
					}
					return nil
				}
			}
			pad := q.level == tlsquic.LevelInitial && (c.cfg.Role == Client || q.frame.FrameType() != 0x1c)
			var group [12]wire.Frame
			frames, k, ack := c.composeLocked(index, ordered, group[:0])
			count = k
			// The first client Handshake send discards all Initial frames.
			// Compute the post-commit slot before that deletion changes the slice.
			commit := index
			if q.level == tlsquic.LevelHandshake && c.cfg.Role == Client && (c.keysWrite[tlsquic.LevelInitial] != nil || c.keysRead[tlsquic.LevelInitial] != nil) {
				for _, prior := range c.pending[:index] {
					if prior.level == tlsquic.LevelInitial {
						commit--
					}
				}
			}
			var err error
			if c.mp == nil && q.level == tlsquic.LevelApplication && c.state == StateEstablished {
				// The head and every extra frame have already passed the
				// liveness check. No unlock or route selection in between.
				err = c.writeRouteLocked(q.level, frames, pad, c.paths.active, false, nil)
			} else {
				err = c.sendFramesLocked(q.level, frames, pad)
			}
			if err != nil {
				if c.cfg.StreamTrace != nil && errors.Is(err, errPacingBlocked) {
					c.tracePacingBlocked(frames)
				}
				if p := c.perf; p != nil {
					switch {
					case errors.Is(err, errAmplificationBlocked):
						p.AmplificationBlocked++
					case errors.Is(err, errCongestionBlocked):
						p.CongestionBlocked++
					case errors.Is(err, errPacingBlocked):
						p.PacingBlocked++
					}
				}
				if c.state != StateClosed && (errors.Is(err, errAmplificationBlocked) || errors.Is(err, errCongestionBlocked) || errors.Is(err, errPacingBlocked)) {
					return nil
				}
				return err
			}
			index = commit
			if ack {
				c.spaces[2].ackPending = false
			}
			sent++
			if len(c.out) > 0 {
				bytes += len(c.out[len(c.out)-1].Data)
			}
			for _, item := range c.pending[index : index+count] {
				c.noteScheduledFrame(item)
			}
		} else if f, ok := outgoingStream(q.frame); ok {
			// Only this removal consumes the obsolete queue entry.
			f.ReleaseData()
		}
		ordered -= count
		if index == 0 {
			clear(c.pending[:count])
			c.pending = c.pending[count:]
			continue
		}
		copy(c.pending[index:], c.pending[index+count:])
		clear(c.pending[len(c.pending)-count:])
		c.pending = c.pending[:len(c.pending)-count]
	}
	return nil
}
