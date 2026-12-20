package transport

import (
	"sync"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// A managed write moves from the scheduler to recovery and back on loss.
// Carry the frame and its most common one-element recovery list together.
// A PTO sends a separate copy. Only acknowledgement returns the carrier.
// Split, replacement and cancellation may instead drop it for the GC.
type flightStream struct {
	wire.StreamFrame
	single [1]any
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
