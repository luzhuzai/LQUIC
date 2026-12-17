package webtransport

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"unicode/utf8"
)

const (
	// CloseSessionCapsuleType is the WT_CLOSE_SESSION capsule type.
	CloseSessionCapsuleType uint64 = 0x2843
	// SessionGoneErrorCode is used when terminating streams associated with a
	// closed WebTransport session.
	SessionGoneErrorCode            uint64 = 0x170d7b68
	BufferedStreamRejectedErrorCode uint64 = 0x3994bd84
	FlowControlErrorCode            uint64 = 0x045d4487
	ALPNErrorCode                   uint64 = 0x0817b3dd
	RequirementsNotMetErrorCode     uint64 = 0x212c0d48
	DrainSessionCapsuleType         uint64 = 0x78ae
	MaxDataCapsuleType              uint64 = 0x190b4d3d
	MaxStreamDataCapsuleType        uint64 = 0x190b4d3e
	MaxStreamsBidiCapsuleType       uint64 = 0x190b4d3f
	MaxStreamsUniCapsuleType        uint64 = 0x190b4d40
	DataBlockedCapsuleType          uint64 = 0x190b4d41
	StreamDataBlockedCapsuleType    uint64 = 0x190b4d42
	StreamsBlockedBidiCapsuleType   uint64 = 0x190b4d43
	StreamsBlockedUniCapsuleType    uint64 = 0x190b4d44
	// HTTP3MessageErrorCode is used for malformed WT_CLOSE_SESSION capsules.
	HTTP3MessageErrorCode uint64 = 0x10e
	MaxCloseMessageSize          = 1024
)

var ErrInvalidCloseSession = errors.New("webtransport: invalid WT_CLOSE_SESSION capsule")

// SessionCloseInfo carries the application close code and UTF-8 reason from a
// WT_CLOSE_SESSION capsule. A clean CONNECT stream FIN without a capsule is
// represented by the zero value.
type SessionCloseInfo struct {
	Code    uint32
	Message string
}

// EncodeCloseSessionCapsule encodes one WT_CLOSE_SESSION capsule.
func EncodeCloseSessionCapsule(code uint64, message string) ([]byte, error) {
	if code > math.MaxUint32 {
		return nil, fmt.Errorf("webtransport: close code %d exceeds 32-bit range", code)
	}
	if !utf8.ValidString(message) {
		return nil, errors.New("webtransport: close message is not valid UTF-8")
	}
	if len(message) > MaxCloseMessageSize {
		return nil, fmt.Errorf("webtransport: close message exceeds %d bytes", MaxCloseMessageSize)
	}
	payload := make([]byte, 4, 4+len(message))
	binary.BigEndian.PutUint32(payload, uint32(code))
	payload = append(payload, message...)
	capsule, err := appendVarint(nil, CloseSessionCapsuleType)
	if err != nil {
		return nil, err
	}
	capsule, err = appendVarint(capsule, uint64(len(payload)))
	if err != nil {
		return nil, err
	}
	return append(capsule, payload...), nil
}

// ReadCloseSessionCapsule consumes capsules until it finds WT_CLOSE_SESSION
// or the CONNECT stream ends. Unknown capsule types are skipped as required by
// the Capsule Protocol. found is false for a clean stream FIN without a close
// capsule, which treats as a zero-code, empty-message close.
func ReadCloseSessionCapsule(r io.Reader) (info SessionCloseInfo, found bool, err error) {
	for {
		c, err := ReadCapsule(r)
		if err != nil {
			return SessionCloseInfo{}, false, err
		}
		if c.Type == CloseSessionCapsuleType {
			return c.Close, true, nil
		}
	}
}

// Capsule carries a decoded session control message. Limit is used for
// MAX_* and *_BLOCKED capsules. Unknown capsules are skipped in constant space.
type Capsule struct {
	Type  uint64
	Limit uint64
	Close SessionCloseInfo
}

var ErrInvalidFlowControl = errors.New("webtransport: malformed session flow control capsule")

// EncodeControlCapsule encodes a drain or session flow-control message.
func EncodeControlCapsule(typ, value uint64) ([]byte, error) {
	var b []byte
	var err error
	switch typ {
	case DrainSessionCapsuleType:
	case MaxStreamsBidiCapsuleType, MaxStreamsUniCapsuleType, StreamsBlockedBidiCapsuleType, StreamsBlockedUniCapsuleType:
		if value > 1<<60 {
			return nil, ErrInvalidFlowControl
		}
		fallthrough
	case MaxDataCapsuleType, DataBlockedCapsuleType:
		b, err = appendVarint(nil, value)
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrInvalidFlowControl
	}
	buf, _ := appendVarint(nil, typ)
	return append(append(buf, byte(len(b))), b...), nil
}

// ReadCapsule decodes one capsule. Only a clean end between capsules returns
// io.EOF, so truncation cannot be confused with a successful session close.
func ReadCapsule(r io.Reader) (c Capsule, err error) {
	c.Type, err = readVarint(r)
	if err != nil {
		return c, err
	}
	n, err := readVarint(r)
	if err != nil {
		return c, fmt.Errorf("%w: capsule length: %v", ErrInvalidCloseSession, err)
	}
	switch c.Type {
	case CloseSessionCapsuleType:
		if n < 4 || n > 4+MaxCloseMessageSize {
			return c, ErrInvalidCloseSession
		}
		b := make([]byte, n)
		if _, err = io.ReadFull(r, b); err != nil || !utf8.Valid(b[4:]) {
			return c, ErrInvalidCloseSession
		}
		c.Close = SessionCloseInfo{Code: binary.BigEndian.Uint32(b), Message: string(b[4:])}
	case DrainSessionCapsuleType:
		if n != 0 {
			return c, ErrInvalidCloseSession
		}
	case MaxStreamsBidiCapsuleType, MaxStreamsUniCapsuleType, StreamsBlockedBidiCapsuleType, StreamsBlockedUniCapsuleType, MaxDataCapsuleType, DataBlockedCapsuleType:
		if n == 0 || n > 8 {
			return c, ErrInvalidFlowControl
		}
		v := &io.LimitedReader{R: r, N: int64(n)}
		c.Limit, err = readVarint(v)
		if err != nil || v.N != 0 {
			return c, ErrInvalidFlowControl
		}
		if c.Type != MaxDataCapsuleType && c.Type != DataBlockedCapsuleType && c.Limit > 1<<60 {
			return c, ErrInvalidFlowControl
		}
	default:
		if _, err = io.CopyN(io.Discard, r, int64(n)); err != nil {
			return c, io.ErrUnexpectedEOF
		}
	}
	return c, nil
}
