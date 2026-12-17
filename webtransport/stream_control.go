package webtransport

import (
	"errors"
	"math"
)

const (
	firstApplicationError uint64 = 0x52e4a40fa8db
	lastApplicationError  uint64 = 0x52e5ac983162
)

var ErrUnsupported = errors.New("webtransport: operation not supported by session transport")

// ApplicationError maps a 32-bit WebTransport application error into the
// HTTP/3 code space, skipping reserved HTTP/3 codepoints.
func ApplicationError(code uint64) (uint64, error) {
	if code > math.MaxUint32 {
		return 0, errors.New("webtransport: stream error code exceeds 32 bits")
	}
	return firstApplicationError + code + code/30, nil
}

// ParseApplicationError returns false for protocol-level errors, including
// WT_SESSION_GONE and the reserved HTTP/3 error codepoints.
func ParseApplicationError(code uint64) (uint64, bool) {
	if code < firstApplicationError || code > lastApplicationError || (code-0x21)%31 == 0 {
		return 0, false
	}
	shifted := code - firstApplicationError
	return shifted - shifted/31, true
}

// CancelRead emits STOP_SENDING with an application error.
func (s *WebTransportStream) CancelRead(code uint64) error {
	h, err := ApplicationError(code)
	if err != nil {
		return err
	}
	if c, ok := s.Stream.(interface{ CancelRead(uint64) error }); ok {
		err = c.CancelRead(h)
		if err == nil {
			s.release()
		}
		return err
	}
	return ErrUnsupported
}

// CancelWrite reliably delivers the stream preamble before resetting.
func (s *WebTransportStream) CancelWrite(code uint64) error {
	return s.CancelWriteAt(code, 0)
}

// CancelWriteAt additionally requires reliable delivery of the first
// reliableSize bytes of application data. The wire offset includes the
// stream preamble on streams initiated by this endpoint.
func (s *WebTransportStream) CancelWriteAt(code, reliableSize uint64) error {
	h, err := ApplicationError(code)
	if err != nil {
		return err
	}
	if c, ok := s.Stream.(interface{ CancelWriteAt(uint64, uint64) error }); ok {
		return c.CancelWriteAt(h, reliableSize)
	}
	return ErrUnsupported
}

// ResetCode reports the application error received in a peer reset.
func (s *WebTransportStream) ResetCode() (uint64, bool) {
	if c, ok := s.Stream.(interface{ ResetCode() (uint64, bool) }); ok {
		if code, set := c.ResetCode(); set {
			return ParseApplicationError(code)
		}
	}
	return 0, false
}

// StopCode reports the application error received in STOP_SENDING.
func (s *WebTransportStream) StopCode() (uint64, bool) {
	if c, ok := s.Stream.(interface{ StopCode() (uint64, bool) }); ok {
		if code, set := c.StopCode(); set {
			return ParseApplicationError(code)
		}
	}
	return 0, false
}

// Drain signals the peer to wind down this session. Existing streams and
// datagrams remain usable.
func (s *Session) Drain() error {
	if err := s.checkOpen(); err != nil {
		return err
	}
	if d, ok := s.transport.(interface{ Drain() error }); ok {
		return d.Drain()
	}
	return ErrUnsupported
}

// Draining is closed after a drain request or HTTP/3 GOAWAY. A transport
// without drain support returns a nil channel.
func (s *Session) Draining() <-chan struct{} {
	if d, ok := s.transport.(interface{ Draining() <-chan struct{} }); ok {
		return d.Draining()
	}
	return nil
}

// ExportKeyingMaterial derives TLS keying material bound to this session.
func (s *Session) ExportKeyingMaterial(label string, ctx []byte, length int) ([]byte, error) {
	if err := s.checkOpen(); err != nil {
		return nil, err
	}
	if t, ok := s.transport.(interface {
		ExportKeyingMaterial(string, []byte, int) ([]byte, error)
	}); ok {
		return t.ExportKeyingMaterial(label, ctx, length)
	}
	return nil, ErrUnsupported
}
