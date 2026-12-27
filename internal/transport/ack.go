package transport

import (
	"slices"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Even with maximum-width QUIC integers, 64 ranges fit a 1200-byte packet.
// Intervals descend by PN. Once an interval ages out, the receive floor
// permanently rejects replays below it (RFC 9000 sections 13.2 and 17.1).
const maxAckRanges = 64

type pnSpace struct {
	count             uint64
	next, floor       uint64
	largest           int64
	ranges            []wire.AckRange
	largestAt, ackDue time.Time
	ackPending        bool
	feedback          *ackFeedback
	ecn               wire.ECNCounts
}

func (s *pnSpace) record(pn uint64, now time.Time) bool {
	if pn < s.floor {
		return false
	}
	i := 0
	for i < len(s.ranges) && pn < s.ranges[i].Smallest {
		i++
	}
	if i < len(s.ranges) && pn <= s.ranges[i].Largest {
		return false
	}
	if i > 0 && pn+1 == s.ranges[i-1].Smallest {
		s.ranges[i-1].Smallest = pn
		if i < len(s.ranges) && pn == s.ranges[i].Largest+1 {
			s.ranges[i-1].Smallest = s.ranges[i].Smallest
			s.ranges = slices.Delete(s.ranges, i, i+1)
		}
	} else if i < len(s.ranges) && pn == s.ranges[i].Largest+1 {
		s.ranges[i].Largest = pn
	} else {
		s.ranges = slices.Insert(s.ranges, i, wire.AckRange{Smallest: pn, Largest: pn})
		if len(s.ranges) > maxAckRanges {
			s.floor = s.ranges[maxAckRanges].Largest + 1
			s.ranges = s.ranges[:maxAckRanges]
		}
	}
	if int64(pn) > s.largest {
		s.largest = int64(pn)
		s.largestAt = now
	} else if s.feedback != nil {
		// A new arrival filled an old hole. Repeat the full receive
		// history until the peer has confirmed this newer observation.
		*s.feedback = ackFeedback{}
	}
	if pn < s.floor {
		return false
	}
	s.count++
	return true
}

func (s *pnSpace) scheduleAck(now time.Time, immediate bool, delay time.Duration) {
	if immediate || s.ackPending || delay <= 0 {
		s.ackDue = time.Time{}
	} else {
		s.ackDue = now.Add(min(delay, 10*time.Millisecond))
	}
	s.ackPending = true
}

// Compose at most one ACK under the connection lock. The encoder and
// feedback accounting consume this view before the next composition.
// Recovery never retains ACKs, even when they accompany a STREAM.
func (c *Connection) ackFrameLocked(space int) *wire.AckFrame {
	c.txAck = c.buildAckLocked(space, &c.spaces[space])
	return &c.txAck
}

func outgoingAck(frame wire.Frame) (wire.AckFrame, bool) {
	if ack, ok := frame.(*wire.AckFrame); ok {
		return *ack, true
	}
	ack, ok := frame.(wire.AckFrame)
	return ack, ok
}

func (c *Connection) buildAckLocked(space int, s *pnSpace) wire.AckFrame {
	f := wire.AckFrame{LargestAcked: s.ranges[0].Largest, Ranges: s.ranges}
	if c.mp == nil && space == int(recovery.Application) && s.feedback != nil {
		f.Ranges = s.feedback.advertise(f.Ranges)
	}
	if space == int(recovery.Application) {
		f.Delay = uint64(max(0, time.Since(s.largestAt).Microseconds())) >> c.cfg.TransportParameters.AckDelayExponent
	}
	if s.ecn != (wire.ECNCounts{}) {
		f.ECN = &s.ecn
	}
	return f
}

func (c *Connection) discardLevelLocked(level tlsquic.EncryptionLevel) {
	if c.keysRead[level] == nil && c.keysWrite[level] == nil {
		return
	}
	c.keysRead[level], c.keysWrite[level] = nil, nil
	c.crypto[level] = cryptoRx{}
	// Only long-header packets need a mutable receive copy. The last
	// long-header read key can outlive handshake confirmation with 0-RTT.
	if c.keysRead[tlsquic.LevelInitial] == nil && c.keysRead[tlsquic.LevelHandshake] == nil && c.keysRead[tlsquic.LevelEarly] == nil {
		c.rxPacket = nil
	}
	if level == tlsquic.LevelInitial {
		c.originalInitialRead = nil
		c.clientHello = nil
	}
	if level == tlsquic.LevelEarly {
		for i := range c.pending {
			if c.pending[i].level == level {
				c.pending[i].level = tlsquic.LevelApplication
			}
		}
		return
	}
	c.pending = slices.DeleteFunc(c.pending, func(q queuedFrame) bool { return q.level == level })
	s := levelSpace(level)
	c.spaces[s] = pnSpace{largest: -1}
	c.recovery.DiscardPacketNumberSpace(recovery.Space(s))
}

// An expired PTO is not a loss indication. Probe using an outstanding frame
// where possible, even with a full congestion window (RFC 9002 section 6.2.4).
func (c *Connection) sendPTOProbeLocked(space int) error {
	level := spaceLevel(space)
	if c.keysWrite[level] == nil {
		return nil
	}
	// A loss can move the entire Initial flight back to the send queue
	// while unacknowledged Handshake packets fill the reduced window.
	// The peer needs the missing ServerHello bytes to decrypt any of those
	// packets. Use the second probe allowance for Initial CRYPTO, first
	// on the wire, and leave ordinary congestion control unchanged.
	if level == tlsquic.LevelHandshake && c.cfg.Role == Server && c.keysWrite[tlsquic.LevelInitial] != nil {
		for i, q := range c.pending {
			if _, ok := q.frame.(wire.CryptoFrame); !ok || q.level != tlsquic.LevelInitial {
				continue
			}
			if err := c.sendPacketLocked(q.level, []wire.Frame{q.frame}, true, c.paths.active, true); err != nil {
				return err
			}
			c.pending = slices.Delete(c.pending, i, i+1)
			c.stats.PTOProbes++
			break
		}
	}
	var frame wire.Frame = wire.PingFrame{}
	if p, ok := c.recovery.ProbePacket(recovery.Space(space)); ok {
		for _, v := range p.Frames.Values() {
			if f, ok := v.(wire.Frame); ok {
				if cid, ok := f.(wire.NewConnectionIDFrame); ok {
					if _, active := c.cids.local[cid.Sequence]; !active {
						continue
					}
				}
				if sf, ok := outgoingStream(f); ok && len(sf.Data) > c.streamPayload(sf.StreamID) {
					sf.Data = sf.Data[:c.streamPayload(sf.StreamID)]
					sf.Fin = false
					f = sf
				}
				frame = f
				break
			}
		}
	}
	err := c.sendPacketLocked(level, []wire.Frame{frame}, level == tlsquic.LevelInitial, c.paths.active, true)
	if err == nil {
		c.stats.PTOProbes++
	}
	return err
}

// A stream FIN can be the last packet of a flight. Leave time for a
// response to carry the ACK, but avoid holding a short-path sender for
// many RTTs waiting for a second packet. Preserve the advertised limit.
func (c *Connection) ackDelay(streamEnd bool) time.Duration {
	delay := time.Duration(c.cfg.TransportParameters.MaxAckDelay) * time.Millisecond
	if streamEnd && c.handshakeConfirmed && c.mp == nil && c.recovery.RTT.Initialized {
		delay = min(delay, max(200*time.Microsecond, c.recovery.RTT.Smoothed/2))
	}
	return delay
}
