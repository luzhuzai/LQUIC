package transport

import (
	"errors"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

var ErrReliableResetUnavailable = errors.New("transport: peer did not advertise reset_stream_at")

// SupportsReliableStreamReset reports bilateral draft-11 support, as
// required by WebTransport. Unidirectional negotiation still allows sending
// a RESET_STREAM_AT to a peer that independently advertised support.
func (c *Connection) SupportsReliableStreamReset() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.TransportParameters.ResetStreamAt && c.hasPeerTP && c.peerTP.ResetStreamAt
}

func (s *Stream) ResetCode() (uint64, bool)        { return s.inner.ResetCode() }
func (s *Stream) StopCode() (uint64, bool)         { return s.inner.StopCode() }
func (s *Stream) ReceiveFinalSize() (uint64, bool) { return s.inner.ReceiveFinalSize() }
func (s *Stream) ReceiveOffset() uint64            { return s.inner.ReceiveOffset() }
func (s *Stream) WriteAborted() <-chan struct{}    { return s.inner.WriteAborted() }

// SetReliableSize protects an already-written prefix during a later
// CancelWrite or STOP_SENDING. Offsets are absolute stream byte counts.
func (s *Stream) SetReliableSize(size uint64) error {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if size > 0 && !s.conn.peerTP.ResetStreamAt {
		return ErrReliableResetUnavailable
	}
	return s.inner.SetReliableSize(size)
}

// CancelWrite aborts the send side, preserving any SetReliableSize prefix.
func (s *Stream) CancelWrite(code uint64) error { return s.cancel(code, nil) }

// CancelWriteAt resets the stream after reliably delivering the prefix of
// reliableSize bytes. A subsequent call may only reduce that size.
func (s *Stream) CancelWriteAt(code, reliableSize uint64) error { return s.cancel(code, &reliableSize) }

func (s *Stream) cancel(code uint64, size *uint64) error {
	c := s.conn
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state >= StateClosing {
		return c.closeErr
	}
	if _, ok := c.streamManager.Get(s.ID()); !ok {
		return nil
	}
	if err := c.resetSendLocked(s.inner, code, size); err != nil {
		return err
	}
	return c.flushLocked()
}

func (c *Connection) resetSendLocked(st *streams.Stream, code uint64, size *uint64) error {
	if code > wire.MaxVarInt || size != nil && *size > wire.MaxVarInt {
		return wire.ErrValueRange
	}
	if size != nil && *size > 0 && !c.peerTP.ResetStreamAt {
		return ErrReliableResetUnavailable
	}
	reliable, final, changed, err := st.BeginReset(code, size)
	if err != nil || !changed {
		return err
	}
	id := st.ID()
	// BeginReset serialized with the last admitted write. Include any
	// staged frames in the same reliable-prefix rewrite as pending data.
	if c.writes.Enabled() {
		c.drainWritesLocked()
	}
	// Retain obligations for bytes below the committed prefix in every
	// outstanding packet, including PTO copies and independent MP paths.
	edit := func(v any) any {
		if f, ok := outgoingStream(v); ok {
			if f.StreamID != id {
				return v
			}
			if f.Offset >= reliable || len(f.Data) == 0 {
				f.ReleaseData()
				return nil
			}
			f.Data = f.Data[:min(uint64(len(f.Data)), reliable-f.Offset)]
			f.Fin = false
			if owner, ok := v.(*flightStream); ok {
				// Keep the prefix on its original carrier. PTO copies are
				// detached values and are trimmed separately.
				owner.StreamFrame = f
				return owner
			}
			return f
		}
		switch f := v.(type) {
		case wire.ResetStreamAtFrame:
			if f.StreamID == id {
				return nil
			}
		case wire.ResetStreamFrame:
			if f.StreamID == id {
				return nil
			}
		}
		return v
	}
	if c.recovery != nil {
		c.recovery.RewriteFrames(recovery.Application, edit)
	}
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.cc != nil {
				r.cc.RewriteFrames(recovery.Application, edit)
			}
		}
	}
	kept := c.pending[:0]
	for _, q := range c.pending {
		if v := edit(q.frame); v != nil {
			q.frame = v.(wire.Frame)
			kept = append(kept, q)
		}
	}
	clear(c.pending[len(kept):])
	c.pending = kept
	var frame wire.Frame = wire.ResetStreamFrame{StreamID: id, ErrorCode: code, FinalSize: final}
	if c.peerTP.ResetStreamAt {
		frame = wire.ResetStreamAtFrame{StreamID: id, ErrorCode: code, FinalSize: final, ReliableSize: reliable}
	}
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: frame})
	c.signalActivityLocked()
	return nil
}

func (c *Connection) ackStreamFrameLocked(v any) {
	var st *streams.Stream
	if f, ok := outgoingStream(v); ok {
		st, _ = c.streamManager.Get(f.StreamID)
		if st != nil {
			st.AckData(f.Offset, f.Offset+uint64(len(f.Data)), f.Fin)
		}
	} else {
		switch f := v.(type) {
		case wire.ResetStreamAtFrame:
			st, _ = c.streamManager.Get(f.StreamID)
			if st != nil {
				st.AckReset(f.ReliableSize)
			}
		case wire.ResetStreamFrame:
			st, _ = c.streamManager.Get(f.StreamID)
			if st != nil {
				st.AckReset(0)
			}
		}
	}
	if st != nil {
		c.maybeReapStreamLocked(st.ID(), st)
	}
}

func (c *Connection) receiveResetLocked(level tlsquic.EncryptionLevel, id, code, final, reliable uint64) error {
	if level != tlsquic.LevelEarly && level != tlsquic.LevelApplication {
		return errors.New("transport: stream reset outside application data")
	}
	if reliable > final {
		return wire.ErrMalformed
	}
	if canRead, _ := streamDirections(c.cfg.Role, id); !canRead {
		return errStreamState
	}
	if c.retiredStreams.contains(id) {
		saved, closed := c.retiredStreams.finalSize(id)
		if !closed {
			return nil
		}
		if saved != final {
			return streams.ErrFinalSize
		}
		return c.recordResetCodeLocked(id, code)
	}
	st, err := c.getOrOpenPeerReceiveStreamLocked(id)
	if err != nil {
		return err
	}
	if err = st.ResetAt(final, code, reliable); err != nil {
		return err
	}
	c.extendReceiveCreditLocked(st)
	c.maybeReapStreamLocked(id, st)
	return nil
}
