package transport

import (
	"fmt"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// ConnectionCloseError preserves the wire error space and origin. Remote
// reason strings are untrusted. Error quotes them for logging.
type ConnectionCloseError struct {
	Remote, Application bool
	Code, FrameType     uint64
	Reason              string
}

func (e *ConnectionCloseError) Error() string {
	if e.Remote {
		return fmt.Sprintf("peer closed connection: code=%d reason=%q", e.Code, e.Reason)
	}
	if e.Application {
		return fmt.Sprintf("application close %d: %s", e.Code, e.Reason)
	}
	return fmt.Sprintf("transport close %d: %s", e.Code, e.Reason)
}

const (
	transportErrInternalError     = uint64(0x01)
	transportErrProtocolViolation = uint64(0x0a)
	transportErrCryptoBase        = uint64(0x100)
)

// CloseWithTransportError starts the QUIC closing procedure with a transport
// CONNECTION_CLOSE. The connection remains in StateClosing for at least three
// PTOs, retransmitting the close at PTO intervals, unless a peer close moves it
// to StateDraining sooner.
func (c *Connection) CloseWithTransportError(code, offendingFrameType uint64, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state >= StateClosing {
		return nil
	}
	c.initiateTransportCloseLocked(code, offendingFrameType, reason)
	return c.flushLocked()
}

func (c *Connection) initiateTransportCloseLocked(code, frameType uint64, reason string) {
	c.initiateCloseLocked(wire.ConnectionCloseFrame{
		ErrorCode: code, OffendingFrameType: frameType, Reason: []byte(reason),
	}, &ConnectionCloseError{Code: code, FrameType: frameType, Reason: reason})
}

func (c *Connection) initiateCloseLocked(frame wire.ConnectionCloseFrame, err error) {
	if c.state >= StateClosing {
		return
	}
	level, ok := c.closeWriteLevelLocked(frame.Application)
	if !ok {
		// An application error cannot be sent in Initial or Handshake packets.
		// If application keys have not arrived yet, use a transport error at the
		// highest available level, as allowed by RFC 9000.
		frame = wire.ConnectionCloseFrame{ErrorCode: transportErrInternalError, Reason: []byte(err.Error())}
		level, _ = c.closeWriteLevelLocked(false)
	}
	frame.Reason = safeCloseReason(frame.Reason, c.cfg.MaxDatagramSize/2)
	c.closeErr = err
	c.state = StateClosing
	if c.trace != nil {
		c.trace.State("closing")
	}
	c.abortStreamsLocked()
	if c.closed != nil {
		c.closeOnce.Do(func() { close(c.closed) })
	}
	c.closeFrame = &frame
	c.closeLevel = level
	c.closePTO = c.currentPTO()
	c.closeDeadline = time.Now().Add(multiplyDuration(c.closePTO, 3))
	c.pending = []queuedFrame{{level: level, frame: frame}}
	for i := range c.spaces {
		c.spaces[i].ackPending = false
	}
	c.signalActivityLocked()
	if c.tls != nil {
		_ = c.tls.Close()
	}
}

func safeCloseReason(reason []byte, maxBytes int) []byte {
	if maxBytes <= 0 {
		return nil
	}
	// Converting through runes replaces malformed UTF-8, as required by the
	// CONNECTION_CLOSE encoder, then bounds the text to leave room for headers.
	runes := []rune(string(reason))
	out := make([]byte, 0, maxBytes)
	for _, r := range runes {
		encoded := []byte(string(r))
		if len(out)+len(encoded) > maxBytes {
			break
		}
		out = append(out, encoded...)
	}
	return out
}

func (c *Connection) closeWriteLevelLocked(applicationClose bool) (tlsquic.EncryptionLevel, bool) {
	if c.keysWrite[tlsquic.LevelApplication] != nil {
		return tlsquic.LevelApplication, true
	}
	if applicationClose {
		if c.keysWrite[tlsquic.LevelEarly] != nil {
			return tlsquic.LevelEarly, true
		}
		return 0, false
	}
	if c.keysWrite[tlsquic.LevelHandshake] != nil {
		return tlsquic.LevelHandshake, true
	}
	if c.keysWrite[tlsquic.LevelInitial] != nil {
		return tlsquic.LevelInitial, true
	}
	return 0, false
}

func (c *Connection) currentPTO() time.Duration {
	if c.handshakeConfirmed {
		if pto := appPTO(c); pto > 0 {
			return pto
		}
	}
	if c.keysWrite[tlsquic.LevelHandshake] != nil || c.keysRead[tlsquic.LevelHandshake] != nil {
		if pto := c.recovery.PTO(recovery.Handshake, -1); pto > 0 {
			return pto
		}
	}
	if pto := c.recovery.PTO(recovery.Initial, -1); pto > 0 {
		return pto
	}
	return time.Second
}

func (c *Connection) maybeResendCloseLocked(now time.Time) {
	if c.state != StateClosing || c.closeFrame == nil || !c.lastCloseSent.IsZero() && now.Sub(c.lastCloseSent) < c.closePTO {
		return
	}
	for _, q := range c.pending {
		if _, ok := q.frame.(wire.ConnectionCloseFrame); ok {
			return
		}
	}
	c.pending = append(c.pending, queuedFrame{level: c.closeLevel, frame: *c.closeFrame})
}

func (c *Connection) enterDrainingLocked(now time.Time) {
	if c.state == StateClosed || c.state == StateDraining {
		return
	}
	wasClosing := c.state == StateClosing
	c.state = StateDraining
	if c.trace != nil {
		c.trace.State("draining")
	}
	c.abortStreamsLocked()
	if c.closed != nil {
		c.closeOnce.Do(func() { close(c.closed) })
	}
	c.closeFrame = nil
	c.pending = nil
	c.out = nil
	// When a peer close arrives while we are already closing, RFC 9000 keeps
	// the original closing-period end time; draining only suppresses further
	// transmissions. A peer close received during an ordinary connection
	// starts a fresh three-PTO draining period.
	if !wasClosing || c.closeDeadline.IsZero() {
		c.closeDeadline = now.Add(multiplyDuration(c.currentPTO(), 3))
	}
	if c.tls != nil {
		_ = c.tls.Close()
	}
	c.signalActivityLocked()
}

func (c *Connection) finishClosedLocked() {
	if c.state == StateClosed {
		return
	}
	c.state = StateClosed
	if c.trace != nil {
		c.trace.State("closed")
	}
	c.pending = nil
	c.out = nil
	c.closeOnce.Do(func() { close(c.closed) })
	c.signalActivityLocked()
}

func multiplyDuration(d time.Duration, n int64) time.Duration {
	if d <= 0 {
		return time.Second * time.Duration(n)
	}
	if d > time.Duration(1<<63-1)/time.Duration(n) {
		return time.Duration(1<<63 - 1)
	}
	return d * time.Duration(n)
}

// Stop admission before Done closes or a stream abort callback can start.
// Discard staged data without adding it to pending during teardown.
func (c *Connection) abortStreamsLocked() {
	if c.writes.Enabled() {
		c.writes.Stop()
		c.writes.Drain(func(f wire.StreamFrame) { f.ReleaseData() })
	}
	// The application may keep a closed connection or stream alive. Drop
	// references to replayable 0-RTT data and outstanding STREAM slices on
	// every path. Never recycle aliased frames. Closing only retransmits
	// closeFrame, using the original RTT and congestion state.
	c.pending, c.order, c.ackScratch = nil, nil, nil
	c.spareBatch = nil
	c.earlyRequests, c.earlyFrames = nil, nil
	if c.recovery != nil {
		c.recovery.EndStreamRecovery()
	}
	if c.mp != nil {
		for _, r := range c.mp.routes {
			if r.cc != nil {
				r.cc.EndStreamRecovery()
			}
		}
	}
	if c.streamManager != nil {
		c.streamManager.AbortReads()
	}
}
