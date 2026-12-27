package transport

import (
	"sync"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// A managed write moves from the scheduler to recovery and back on loss.
// A single-frame packet points directly to this carrier.
// A PTO sends a separate copy. Only acknowledgement returns the carrier.
// Split, replacement and cancellation may instead drop it for the GC.
type flightStream struct {
	wire.StreamFrame
}

var flightStreams = sync.Pool{New: func() any { return new(flightStream) }}

func newFlightStream(frame wire.StreamFrame) *flightStream {
	f := flightStreams.Get().(*flightStream)
	f.StreamFrame = frame
	return f
}

func (f *flightStream) release() {
	f.ReleaseData()
	*f = flightStream{}
	flightStreams.Put(f)
}

// Return a copy so edits to a queued frame never mutate a sent packet.
func outgoingStream(v any) (wire.StreamFrame, bool) {
	if f, ok := v.(*flightStream); ok {
		return f.StreamFrame, true
	}
	f, ok := v.(wire.StreamFrame)
	return f, ok
}

func (c *Connection) applyAcknowledgedLocked(acked []recovery.SentPacket) {
	for len(acked) > 0 {
		packet := &acked[0]
		acked = acked[1:]
		// Coalesce delivery, never packet accounting. Only cross a packet
		// boundary when the next byte belongs to the same stream. Consume
		// each carrier before releasing it, including a zero-length FIN.
		if f, ok := packet.Frames.Single().(*flightStream); ok {
			id, start, end, fin := f.StreamID, f.Offset, f.Offset+uint64(len(f.Data)), f.Fin
			f.release()
			for !fin && len(acked) > 0 {
				next, ok := acked[0].Frames.Single().(*flightStream)
				if !ok || next.StreamID != id || next.Offset != end {
					break
				}
				end += uint64(len(next.Data))
				fin = next.Fin
				next.release()
				acked = acked[1:]
			}
			if st, ok := c.streamManager.Get(id); ok {
				st.AckData(start, end, fin)
				c.maybeReapStreamLocked(id, st)
			}
			continue
		}
		for _, v := range packet.Frames.Values() {
			c.ackStreamFrameLocked(v)
			switch sf := v.(type) {
			case *flightStream:
				sf.release()
			case wire.StreamFrame:
				sf.ReleaseData()
			}
			if retire, ok := v.(wire.PathRetireConnectionIDFrame); ok && c.mp != nil {
				if route := c.mp.routes[retire.PathID]; route != nil {
					route.ids.ackRetirement(retire.Sequence)
				}
			}
			if retire, ok := v.(wire.RetireConnectionIDFrame); ok {
				c.cids.ackRetirement(retire.Sequence)
			}
			if _, ok := v.(wire.HandshakeDoneFrame); ok {
				c.handshakeConfirmed = true
				c.recovery.SetHandshakeConfirmed()
			}
		}
	}
}
