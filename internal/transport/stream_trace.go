package transport

import (
	"context"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// StreamEventKind identifies a local measurement point. A stream can produce
// multiple queued, sent, received and pacing events, including retransmissions.
type StreamEventKind uint8

const (
	StreamOpened        StreamEventKind = iota + 1 // OpenStreamSync or OpenUniStreamSync
	StreamQueued                                   // application bytes or FIN accepted
	StreamSent                                     // UDP write returned successfully
	StreamReceived                                 // authenticated STREAM accepted
	StreamHandlerDone                              // HTTP/3 handler returned
	StreamPacingBlocked                            // packet containing this stream deferred
)

// StreamEvent contains no packet payload. Context is the caller's context on
// StreamOpened only. LockWait measures connection lock acquisition during
// open, write or receive (charged to the first accepted STREAM per UDP input).
// ReadyDepth counts streams awaiting packetization at enqueue.
// EmptyFIN identifies an empty FIN frame on StreamSent.
// Times are local, including Go's monotonic clock for in-process comparisons.
type StreamEvent struct {
	Kind       StreamEventKind
	Conn       *Connection
	StreamID   uint64
	At         time.Time
	Context    context.Context
	LockWait   time.Duration
	ReadyDepth int
	EmptyFIN   bool
}

func (c *Connection) StreamTraceEnabled() bool { return c.cfg.StreamTrace != nil }

// TraceHandlerDone records HTTP/3 handler completion before finalization.
// A handler can already have flushed data by this point.
func TraceHandlerDone(s *Stream) {
	if trace := s.conn.cfg.StreamTrace; trace != nil {
		trace(StreamEvent{Kind: StreamHandlerDone, Conn: s.conn, StreamID: s.ID(), At: time.Now()})
	}
}

// Keep only identifiers on the packet. Recovery may already have released
// the original STREAM payload by the time an asynchronous write completes.
type sendTrace struct {
	conn     *Connection
	id       uint64
	emptyFIN bool
	next     *sendTrace
}

func (c *Connection) tracePacket(d *OutboundDatagram, frames []wire.Frame) {
	tail := &d.trace
	for _, f := range frames {
		if sf, ok := f.(wire.StreamFrame); ok {
			*tail = &sendTrace{conn: c, id: sf.StreamID, emptyFIN: sf.Fin && len(sf.Data) == 0}
			tail = &(*tail).next
		}
	}
}

// RecordDatagramsSent reports exactly the successfully written prefix of a
// UDP system call. Packet composition alone is insufficient for this event.
func RecordDatagramsSent(packets []OutboundDatagram) {
	at := time.Now()
	for i := range packets {
		for tr := packets[i].trace; tr != nil; tr = tr.next {
			tr.conn.cfg.StreamTrace(StreamEvent{Kind: StreamSent, Conn: tr.conn, StreamID: tr.id, At: at, EmptyFIN: tr.emptyFIN})
		}
	}
}

func (c *Connection) tracePacingBlocked(frames []wire.Frame) {
	now := time.Now()
	for i, f := range frames {
		sf, ok := f.(wire.StreamFrame)
		if !ok {
			continue
		}
		duplicate := false
		for _, prev := range frames[:i] {
			if p, ok := prev.(wire.StreamFrame); ok && p.StreamID == sf.StreamID {
				duplicate = true
				break
			}
		}
		if !duplicate {
			c.cfg.StreamTrace(StreamEvent{Kind: StreamPacingBlocked, Conn: c, StreamID: sf.StreamID, At: now})
		}
	}
}

func (c *Connection) lockForStream() time.Duration {
	if c.perf == nil && c.cfg.StreamTrace == nil {
		c.mu.Lock()
		return 0
	}
	start := time.Now()
	c.mu.Lock()
	d := time.Since(start)
	if c.perf != nil {
		c.perf.StreamLockWait.record(d)
	}
	return d
}
