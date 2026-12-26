package wire

import (
	"fmt"
	"unicode/utf8"
)

// Frame is a core RFC 9000 frame with a bounded encoder.
type Frame interface {
	FrameType() uint64
	AppendTo([]byte) ([]byte, error)
}

type PaddingFrame struct{ Length uint64 }

func (PaddingFrame) FrameType() uint64 { return 0 }
func (f PaddingFrame) AppendTo(dst []byte) ([]byte, error) {
	const maxUDPPayload = 65527
	if f.Length == 0 || len(dst) > maxUDPPayload || f.Length > uint64(maxUDPPayload-len(dst)) {
		return nil, ErrValueRange
	}
	return append(dst, make([]byte, int(f.Length))...), nil
}

type PingFrame struct{}

func (PingFrame) FrameType() uint64                   { return 1 }
func (PingFrame) AppendTo(dst []byte) ([]byte, error) { return append(dst, 1), nil }

type AckFrame struct {
	LargestAcked, Delay uint64
	Ranges              []AckRange
	ECN                 *ECNCounts
}

func (f AckFrame) FrameType() uint64 {
	if f.ECN != nil {
		return 3
	}
	return 2
}
func (f AckFrame) AppendTo(dst []byte) ([]byte, error) {
	if len(f.Ranges) == 0 {
		return nil, fmt.Errorf("%w: ACK requires at least one range", ErrMalformed)
	}
	if f.Ranges[0].Largest != f.LargestAcked {
		return nil, fmt.Errorf("%w: first ACK range must end at largest acknowledged", ErrMalformed)
	}
	if f.Ranges[0].Smallest > f.Ranges[0].Largest {
		return nil, ErrMalformed
	}
	if f.ECN != nil {
		dst = append(dst, 3)
	} else {
		dst = append(dst, 2)
	}
	var e error
	for _, v := range []uint64{f.LargestAcked, f.Delay, uint64(len(f.Ranges) - 1), f.Ranges[0].Largest - f.Ranges[0].Smallest} {
		dst, e = appendVar(dst, v)
		if e != nil {
			return nil, e
		}
	}
	prevSmall := f.Ranges[0].Smallest
	for _, r := range f.Ranges[1:] {
		if r.Smallest > r.Largest || prevSmall < 2 || r.Largest > prevSmall-2 {
			return nil, fmt.Errorf("%w: invalid ACK range ordering", ErrMalformed)
		}
		gap := prevSmall - r.Largest - 2
		dst, e = appendVar(dst, gap)
		if e != nil {
			return nil, e
		}
		dst, e = appendVar(dst, r.Largest-r.Smallest)
		if e != nil {
			return nil, e
		}
		prevSmall = r.Smallest
	}
	if f.ECN != nil {
		for _, v := range []uint64{f.ECN.ECT0, f.ECN.ECT1, f.ECN.CE} {
			dst, e = appendVar(dst, v)
			if e != nil {
				return nil, e
			}
		}
	}
	return dst, nil
}

type ResetStreamFrame struct{ StreamID, ErrorCode, FinalSize uint64 }

func (ResetStreamFrame) FrameType() uint64 { return 4 }
func (f ResetStreamFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 4), f.StreamID, f.ErrorCode, f.FinalSize)
}

// ResetStreamAtFrame preserves delivery of [0, ReliableSize) before reset
// (draft-ietf-quic-reliable-stream-reset-11, section 4).
type ResetStreamAtFrame struct{ StreamID, ErrorCode, FinalSize, ReliableSize uint64 }

func (ResetStreamAtFrame) FrameType() uint64 { return 0x24 }
func (f ResetStreamAtFrame) AppendTo(d []byte) ([]byte, error) {
	if f.ReliableSize > f.FinalSize {
		return nil, ErrMalformed
	}
	return appendVars(append(d, 0x24), f.StreamID, f.ErrorCode, f.FinalSize, f.ReliableSize)
}

type StopSendingFrame struct{ StreamID, ErrorCode uint64 }

func (StopSendingFrame) FrameType() uint64 { return 5 }
func (f StopSendingFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 5), f.StreamID, f.ErrorCode)
}

type CryptoFrame struct {
	Offset uint64
	Data   []byte
}

type NewTokenFrame struct{ Token []byte }

func (NewTokenFrame) FrameType() uint64 { return 7 }
func (f NewTokenFrame) AppendTo(d []byte) ([]byte, error) {
	if len(f.Token) == 0 {
		return nil, fmt.Errorf("%w: NEW_TOKEN must not be empty", ErrMalformed)
	}
	d = append(d, 7)
	var err error
	d, err = appendVar(d, uint64(len(f.Token)))
	if err != nil {
		return nil, err
	}
	return append(d, f.Token...), nil
}

func (CryptoFrame) FrameType() uint64 { return 6 }
func (f CryptoFrame) AppendTo(d []byte) ([]byte, error) {
	if f.Offset > MaxVarInt || uint64(len(f.Data)) > MaxVarInt-f.Offset {
		return nil, ErrValueRange
	}
	d = append(d, 6)
	var e error
	d, e = appendVar(d, f.Offset)
	if e != nil {
		return nil, e
	}
	d, e = appendVar(d, uint64(len(f.Data)))
	if e != nil {
		return nil, e
	}
	return append(d, f.Data...), nil
}

// StreamFrame preserves whether the optional Length field was present.
type StreamFrame struct {
	StreamID, Offset uint64
	Data             []byte
	Fin, Length      bool
	pooled           bool
	chunk            *SendChunk
}

func (f StreamFrame) FrameType() uint64 {
	return 8 | boolBit(f.Fin, 1) | boolBit(f.Length, 2) | boolBit(f.Offset != 0, 4)
}
func (f StreamFrame) AppendTo(d []byte) ([]byte, error) {
	if f.Offset > MaxVarInt || uint64(len(f.Data)) > MaxVarInt-f.Offset {
		return nil, ErrValueRange
	}
	d = append(d, byte(f.FrameType()))
	var e error
	d, e = appendVar(d, f.StreamID)
	if e != nil {
		return nil, e
	}
	if f.Offset != 0 {
		d, e = appendVar(d, f.Offset)
		if e != nil {
			return nil, e
		}
	}
	if f.Length {
		d, e = appendVar(d, uint64(len(f.Data)))
		if e != nil {
			return nil, e
		}
	}
	return append(d, f.Data...), nil
}

type MaxDataFrame struct{ Maximum uint64 }

func (MaxDataFrame) FrameType() uint64 { return 0x10 }
func (f MaxDataFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 0x10), f.Maximum)
}

type MaxStreamDataFrame struct{ StreamID, Maximum uint64 }

func (MaxStreamDataFrame) FrameType() uint64 { return 0x11 }
func (f MaxStreamDataFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 0x11), f.StreamID, f.Maximum)
}

type MaxStreamsFrame struct {
	Bidirectional bool
	Maximum       uint64
}

func (f MaxStreamsFrame) FrameType() uint64 {
	if f.Bidirectional {
		return 0x12
	}
	return 0x13
}
func (f MaxStreamsFrame) AppendTo(d []byte) ([]byte, error) {
	if f.Maximum > 1<<60 {
		return nil, ErrValueRange
	}
	return appendVars(append(d, byte(f.FrameType())), f.Maximum)
}

type DataBlockedFrame struct{ Limit uint64 }

func (DataBlockedFrame) FrameType() uint64 { return 0x14 }
func (f DataBlockedFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 0x14), f.Limit)
}

type StreamDataBlockedFrame struct{ StreamID, Limit uint64 }

func (StreamDataBlockedFrame) FrameType() uint64 { return 0x15 }
func (f StreamDataBlockedFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 0x15), f.StreamID, f.Limit)
}

type StreamsBlockedFrame struct {
	Bidirectional bool
	Limit         uint64
}

func (f StreamsBlockedFrame) FrameType() uint64 {
	if f.Bidirectional {
		return 0x16
	}
	return 0x17
}
func (f StreamsBlockedFrame) AppendTo(d []byte) ([]byte, error) {
	if f.Limit > 1<<60 {
		return nil, ErrValueRange
	}
	return appendVars(append(d, byte(f.FrameType())), f.Limit)
}

type NewConnectionIDFrame struct {
	Sequence, RetirePriorTo           uint64
	ConnectionID, StatelessResetToken []byte
}

func (NewConnectionIDFrame) FrameType() uint64 { return 0x18 }
func (f NewConnectionIDFrame) AppendTo(d []byte) ([]byte, error) {
	if len(f.ConnectionID) == 0 || len(f.ConnectionID) > MaxConnectionIDLen || len(f.StatelessResetToken) != 16 || f.RetirePriorTo > f.Sequence {
		return nil, ErrMalformed
	}
	d = append(d, 0x18)
	var e error
	d, e = appendVar(d, f.Sequence)
	if e != nil {
		return nil, e
	}
	d, e = appendVar(d, f.RetirePriorTo)
	if e != nil {
		return nil, e
	}
	d = append(d, byte(len(f.ConnectionID)))
	d = append(d, f.ConnectionID...)
	return append(d, f.StatelessResetToken...), nil
}

type RetireConnectionIDFrame struct{ Sequence uint64 }

func (RetireConnectionIDFrame) FrameType() uint64 { return 0x19 }
func (f RetireConnectionIDFrame) AppendTo(d []byte) ([]byte, error) {
	return appendVars(append(d, 0x19), f.Sequence)
}

type PathChallengeFrame struct{ Data [8]byte }

func (PathChallengeFrame) FrameType() uint64 { return 0x1a }
func (f PathChallengeFrame) AppendTo(d []byte) ([]byte, error) {
	return append(append(d, 0x1a), f.Data[:]...), nil
}

type PathResponseFrame struct{ Data [8]byte }

func (PathResponseFrame) FrameType() uint64 { return 0x1b }
func (f PathResponseFrame) AppendTo(d []byte) ([]byte, error) {
	return append(append(d, 0x1b), f.Data[:]...), nil
}

type ConnectionCloseFrame struct {
	Application                   bool
	ErrorCode, OffendingFrameType uint64
	Reason                        []byte
}

func (f ConnectionCloseFrame) FrameType() uint64 {
	if f.Application {
		return 0x1d
	}
	return 0x1c
}
func (f ConnectionCloseFrame) AppendTo(d []byte) ([]byte, error) {
	if !utf8.Valid(f.Reason) {
		return nil, fmt.Errorf("%w: CONNECTION_CLOSE reason is not UTF-8", ErrMalformed)
	}
	d = append(d, byte(f.FrameType()))
	var e error
	d, e = appendVar(d, f.ErrorCode)
	if e != nil {
		return nil, e
	}
	if !f.Application {
		d, e = appendVar(d, f.OffendingFrameType)
		if e != nil {
			return nil, e
		}
	}
	d, e = appendVar(d, uint64(len(f.Reason)))
	if e != nil {
		return nil, e
	}
	return append(d, f.Reason...), nil
}

type HandshakeDoneFrame struct{}

func (HandshakeDoneFrame) FrameType() uint64                 { return 0x1e }
func (HandshakeDoneFrame) AppendTo(d []byte) ([]byte, error) { return append(d, 0x1e), nil }

// DatagramFrame is an RFC 9221 DATAGRAM frame. Length records the wire
// encoding: true selects type 0x31 (with a length field), while false selects
// type 0x30 (the payload consumes the rest of the packet).
type DatagramFrame struct {
	Data   []byte
	Length bool
}

// PathAckFrame is the Multipath QUIC draft PATH_ACK frame. Its ACK ranges
// acknowledge packets in the packet-number space selected by PathID.
type PathAckFrame struct {
	PathID              uint64
	LargestAcked, Delay uint64
	Ranges              []AckRange
	ECN                 *ECNCounts
}

func (f PathAckFrame) FrameType() uint64 {
	if f.ECN != nil {
		return 0x3f
	}
	return 0x3e
}
func (f PathAckFrame) AppendTo(dst []byte) ([]byte, error) {
	if f.PathID > 0xffffffff {
		return nil, ErrValueRange
	}
	ack := AckFrame{LargestAcked: f.LargestAcked, Delay: f.Delay, Ranges: f.Ranges, ECN: f.ECN}
	encoded, err := ack.AppendTo(nil)
	if err != nil {
		return nil, err
	}
	encoded[0] = byte(f.FrameType())
	dst = append(dst, encoded[0])
	var e error
	dst, e = appendVar(dst, f.PathID)
	if e != nil {
		return nil, e
	}
	return append(dst, encoded[1:]...), nil
}

// PathAbandonFrame informs the peer that the identified path is no longer
// usable. ErrorCode follows the Multipath QUIC draft error code registry.
type PathAbandonFrame struct{ PathID, ErrorCode uint64 }

func (PathAbandonFrame) FrameType() uint64 { return 0x3e75 }
func (f PathAbandonFrame) AppendTo(d []byte) ([]byte, error) {
	if f.PathID > 0xffffffff {
		return nil, ErrValueRange
	}
	d, err := appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	return appendVars(d, f.PathID, f.ErrorCode)
}

type PathStatusFrame struct {
	PathID, Sequence uint64
	Backup           bool
}

func (f PathStatusFrame) FrameType() uint64 {
	if f.Backup {
		return 0x3e76
	}
	return 0x3e77
}
func (f PathStatusFrame) AppendTo(d []byte) ([]byte, error) {
	if f.PathID > 0xffffffff {
		return nil, ErrValueRange
	}
	d, err := appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	return appendVars(d, f.PathID, f.Sequence)
}

type PathNewConnectionIDFrame struct {
	PathID, Sequence, RetirePriorTo uint64
	ConnectionID                    []byte
	StatelessResetToken             [16]byte
}

func (PathNewConnectionIDFrame) FrameType() uint64 { return 0x3e78 }
func (f PathNewConnectionIDFrame) AppendTo(d []byte) ([]byte, error) {
	if f.PathID > 0xffffffff {
		return nil, ErrValueRange
	}
	if len(f.ConnectionID) < 1 || len(f.ConnectionID) > 20 || f.RetirePriorTo > f.Sequence {
		return nil, ErrMalformed
	}
	var err error
	d, err = appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	d, err = appendVars(d, f.PathID, f.Sequence, f.RetirePriorTo)
	if err != nil {
		return nil, err
	}
	d = append(d, byte(len(f.ConnectionID)))
	d = append(d, f.ConnectionID...)
	return append(d, f.StatelessResetToken[:]...), nil
}

type PathRetireConnectionIDFrame struct{ PathID, Sequence uint64 }

func (PathRetireConnectionIDFrame) FrameType() uint64 { return 0x3e79 }
func (f PathRetireConnectionIDFrame) AppendTo(d []byte) ([]byte, error) {
	if f.PathID > 0xffffffff {
		return nil, ErrValueRange
	}
	d, err := appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	return appendVars(d, f.PathID, f.Sequence)
}

type MaxPathIDFrame struct{ Maximum uint64 }

func (MaxPathIDFrame) FrameType() uint64 { return 0x3e7a }
func (f MaxPathIDFrame) AppendTo(d []byte) ([]byte, error) {
	if f.Maximum > 0xffffffff {
		return nil, ErrValueRange
	}
	d, err := appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	return appendVars(d, f.Maximum)
}

type PathsBlockedFrame struct{ Maximum uint64 }

func (PathsBlockedFrame) FrameType() uint64 { return 0x3e7b }
func (f PathsBlockedFrame) AppendTo(d []byte) ([]byte, error) {
	if f.Maximum > 0xffffffff {
		return nil, ErrValueRange
	}
	d, err := appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	return appendVars(d, f.Maximum)
}

type PathCIDsBlockedFrame struct{ PathID, NextSequence uint64 }

func (PathCIDsBlockedFrame) FrameType() uint64 { return 0x3e7c }
func (f PathCIDsBlockedFrame) AppendTo(d []byte) ([]byte, error) {
	if f.PathID > 0xffffffff {
		return nil, ErrValueRange
	}
	d, err := appendVar(d, f.FrameType())
	if err != nil {
		return nil, err
	}
	return appendVars(d, f.PathID, f.NextSequence)
}

func (f DatagramFrame) FrameType() uint64 {
	if f.Length {
		return 0x31
	}
	return 0x30
}

func (f DatagramFrame) AppendTo(d []byte) ([]byte, error) {
	d = append(d, byte(f.FrameType()))
	if f.Length {
		var err error
		d, err = appendVar(d, uint64(len(f.Data)))
		if err != nil {
			return nil, err
		}
	}
	return append(d, f.Data...), nil
}

func appendVars(d []byte, vs ...uint64) ([]byte, error) {
	var e error
	for _, v := range vs {
		d, e = appendVar(d, v)
		if e != nil {
			return nil, e
		}
	}
	return d, nil
}
func boolBit(v bool, b uint64) uint64 {
	if v {
		return b
	}
	return 0
}

// ParseFrames parses frames until src is consumed. Stream data with no Length
// field consumes the remainder of src. Unknown extension frames are rejected.
func ParseFrames(src []byte) ([]Frame, error) {
	return parseFrames(src, nil, false, nil)
}

// ParseFrameViews borrows STREAM payloads until the next packet. The
// transport must finish reassembly before returning its input buffer.
func ParseFrameViews(src []byte, scratch []Frame) ([]Frame, error) {
	return parseFrames(src, scratch[:0], true, nil)
}

// FrameDecoder borrows packet bytes and reuses its first STREAM and ACK
// descriptors across packets. These two descriptors are returned as
// *StreamFrame and *AckFrame. Additional frames retain their usual value
// representation. All views are valid only until Release.
type FrameDecoder struct {
	frames [8]Frame
	stream StreamFrame
	ack    AckFrame
	ranges [4]AckRange
	counts ECNCounts
}

func (d *FrameDecoder) Parse(src []byte) ([]Frame, error) {
	return parseFrames(src, d.frames[:0], true, d)
}

// Release drops references to input bytes and any large ACK range lists.
// Call after each Parse, even on error, before reusing this decoder.
func (d *FrameDecoder) Release() {
	clear(d.frames[:])
	d.stream.Data = nil
	d.ack.Ranges = nil
	d.ack.ECN = nil
}

func parseFrames(src []byte, frames []Frame, borrow bool, d *FrameDecoder) ([]Frame, error) {
	var haveStream, haveAck bool
	for off := 0; off < len(src); {
		start := off
		typ, typeLen, typeErr := ParseVarInt(src[off:])
		if typeErr != nil {
			return nil, fmt.Errorf("frame at offset %d: %w", start, typeErr)
		}
		if typeLen != VarIntLen(typ) {
			return nil, fmt.Errorf("%w: non-minimal frame type %#x", ErrMalformed, typ)
		}
		off += typeLen
		if typ == 0 {
			for off < len(src) && src[off] == 0 {
				off++
			}
			frames = append(frames, PaddingFrame{Length: uint64(off - start)})
			continue
		}
		var f Frame
		var err error
		switch {
		case typ == 1:
			f = PingFrame{}
		case typ == 7:
			f, off, err = parseNewToken(src, off)
		case typ == 2 || typ == 3:
			if d != nil && !haveAck {
				d.ack, off, err = parseAck(src, off, typ, d.ranges[:], &d.counts)
				f = &d.ack
				haveAck = true
			} else {
				f, off, err = parseAck(src, off, typ, nil, nil)
			}
		case typ == 4:
			v, e := parseMany(src, &off, 3)
			err = e
			if e == nil {
				f = ResetStreamFrame{v[0], v[1], v[2]}
			}
		case typ == 0x24:
			v, e := parseMany(src, &off, 4)
			err = e
			if err == nil {
				if v[3] > v[2] {
					err = ErrMalformed
				} else {
					f = ResetStreamAtFrame{v[0], v[1], v[2], v[3]}
				}
			}
		case typ == 5:
			v, e := parseMany(src, &off, 2)
			err = e
			if e == nil {
				f = StopSendingFrame{v[0], v[1]}
			}
		case typ == 6:
			v, e := parseMany(src, &off, 2)
			err = e
			if e == nil {
				n, ee := checkedInt(v[1])
				if ee != nil {
					err = ee
				} else if v[0] > MaxVarInt-uint64(n) {
					err = ErrValueRange
				} else if n > len(src)-off {
					err = ErrTruncated
				} else {
					f = CryptoFrame{Offset: v[0], Data: append([]byte(nil), src[off:off+n]...)}
					off += n
				}
			}
		case typ >= 8 && typ <= 0xf:
			if d != nil && !haveStream {
				d.stream, off, err = parseStream(src, off, typ, true)
				f = &d.stream
				haveStream = true
			} else {
				f, off, err = parseStream(src, off, typ, borrow)
			}
		case typ >= 0x10 && typ <= 0x17:
			f, off, err = parseFlow(src, off, typ)
		case typ == 0x18:
			f, off, err = parseNewCID(src, off)
		case typ == 0x19:
			v, e := parseMany(src, &off, 1)
			err = e
			if e == nil {
				f = RetireConnectionIDFrame{v[0]}
			}
		case typ == 0x1a || typ == 0x1b:
			if len(src)-off < 8 {
				err = ErrTruncated
			} else {
				var x [8]byte
				copy(x[:], src[off:off+8])
				off += 8
				if typ == 0x1a {
					f = PathChallengeFrame{x}
				} else {
					f = PathResponseFrame{x}
				}
			}
		case typ == 0x1c || typ == 0x1d:
			f, off, err = parseClose(src, off, typ)
		case typ == 0x1e:
			f = HandshakeDoneFrame{}
		case typ == 0x30 || typ == 0x31:
			f, off, err = parseDatagram(src, off, typ)
		case typ == 0x3e || typ == 0x3f:
			f, off, err = parsePathAck(src, off, typ)
		case typ == 0x3e75:
			f, off, err = parsePathTwoValues(src, off, typ)
		case typ == 0x3e76 || typ == 0x3e77:
			f, off, err = parsePathTwoValues(src, off, typ)
		case typ == 0x3e78:
			f, off, err = parsePathNewCID(src, off)
		case typ == 0x3e79 || typ == 0x3e7c:
			f, off, err = parsePathTwoValues(src, off, typ)
		case typ == 0x3e7a || typ == 0x3e7b:
			f, off, err = parsePathOneValue(src, off, typ)
		default:
			err = fmt.Errorf("%w: unsupported frame type 0x%x", ErrMalformed, typ)
		}
		if err != nil {
			return nil, fmt.Errorf("frame at offset %d: %w", start, err)
		}
		if f == nil || off <= start || off > len(src) {
			return nil, fmt.Errorf("%w: invalid frame parser progress", ErrMalformed)
		}
		frames = append(frames, f)
	}
	return frames, nil
}

func parsePathAck(src []byte, off int, typ uint64) (Frame, int, error) {
	pathID, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	if pathID > 0xffffffff {
		return nil, off, ErrValueRange
	}
	a, end, err := parseAck(src, off, typ-0x3c, nil, nil)
	if err != nil {
		return nil, end, err
	}
	return PathAckFrame{PathID: pathID, LargestAcked: a.LargestAcked, Delay: a.Delay, Ranges: a.Ranges, ECN: a.ECN}, end, nil
}

func parsePathTwoValues(src []byte, off int, typ uint64) (Frame, int, error) {
	a, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	b, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	if a > 0xffffffff {
		return nil, off, ErrValueRange
	}
	switch typ {
	case 0x3e75:
		return PathAbandonFrame{PathID: a, ErrorCode: b}, off, nil
	case 0x3e76:
		return PathStatusFrame{PathID: a, Sequence: b, Backup: true}, off, nil
	case 0x3e77:
		return PathStatusFrame{PathID: a, Sequence: b}, off, nil
	case 0x3e79:
		return PathRetireConnectionIDFrame{PathID: a, Sequence: b}, off, nil
	default:
		return PathCIDsBlockedFrame{PathID: a, NextSequence: b}, off, nil
	}
}

func parsePathOneValue(src []byte, off int, typ uint64) (Frame, int, error) {
	v, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	if v > 0xffffffff {
		return nil, off, ErrValueRange
	}
	if typ == 0x3e7a {
		return MaxPathIDFrame{Maximum: v}, off, nil
	}
	return PathsBlockedFrame{Maximum: v}, off, nil
}

func parsePathNewCID(src []byte, off int) (Frame, int, error) {
	pathID, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	values, err := parseMany(src, &off, 2)
	if err != nil {
		return nil, off, err
	}
	if pathID > 0xffffffff {
		return nil, off, ErrValueRange
	}
	if off >= len(src) {
		return nil, off, ErrTruncated
	}
	n := int(src[off])
	off++
	if n == 0 || n > MaxConnectionIDLen || len(src)-off < n+16 {
		return nil, off, ErrMalformed
	}
	cid := append([]byte(nil), src[off:off+n]...)
	off += n
	var token [16]byte
	copy(token[:], src[off:off+16])
	off += 16
	if values[1] > values[0] {
		return nil, off, ErrMalformed
	}
	return PathNewConnectionIDFrame{PathID: pathID, Sequence: values[0], RetirePriorTo: values[1], ConnectionID: cid, StatelessResetToken: token}, off, nil
}

func parseDatagram(src []byte, off int, typ uint64) (Frame, int, error) {
	if typ == 0x30 {
		return DatagramFrame{Data: append([]byte(nil), src[off:]...), Length: false}, len(src), nil
	}
	n, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	length, err := checkedInt(n)
	if err != nil {
		return nil, off, err
	}
	if length > len(src)-off {
		return nil, off, ErrTruncated
	}
	return DatagramFrame{Data: append([]byte(nil), src[off:off+length]...), Length: true}, off + length, nil
}

func parseNewToken(src []byte, off int) (Frame, int, error) {
	n, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	if n == 0 {
		return nil, off, fmt.Errorf("%w: NEW_TOKEN must not be empty", ErrMalformed)
	}
	length, err := checkedInt(n)
	if err != nil {
		return nil, off, err
	}
	if length > len(src)-off {
		return nil, off, ErrTruncated
	}
	token := append([]byte(nil), src[off:off+length]...)
	return NewTokenFrame{Token: token}, off + length, nil
}

func parseMany(src []byte, off *int, n int) ([]uint64, error) {
	v := make([]uint64, n)
	if err := parseValues(src, off, v); err != nil {
		return nil, err
	}
	return v, nil
}

func parseValues(src []byte, off *int, values []uint64) error {
	for i := range values {
		v, err := parseVar(src, off)
		if err != nil {
			return err
		}
		values[i] = v
	}
	return nil
}

func parseAck(src []byte, off int, typ uint64, scratch []AckRange, counts *ECNCounts) (AckFrame, int, error) {
	var v [4]uint64
	if err := parseValues(src, &off, v[:]); err != nil {
		return AckFrame{}, off, err
	}
	count, err := checkedInt(v[2])
	if err != nil {
		return AckFrame{}, off, err
	}
	// Each additional range consumes at least two single-byte integers.
	if count > (len(src)-off)/2 {
		return AckFrame{}, off, ErrTruncated
	}
	if v[3] > v[0] {
		return AckFrame{}, off, fmt.Errorf("%w: ACK first range exceeds largest acknowledged", ErrMalformed)
	}
	if count+1 > cap(scratch) {
		scratch = make([]AckRange, count+1)
	}
	ranges := scratch[: count+1 : count+1]
	ranges[0] = AckRange{Smallest: v[0] - v[3], Largest: v[0]}
	prev := ranges[0].Smallest
	for i := 0; i < count; i++ {
		gap, e := parseVar(src, &off)
		if e != nil {
			return AckFrame{}, off, e
		}
		rlen, e := parseVar(src, &off)
		if e != nil {
			return AckFrame{}, off, e
		}
		if gap > prev || prev-gap < 2 {
			return AckFrame{}, off, fmt.Errorf("%w: invalid ACK gap", ErrMalformed)
		}
		largest := prev - gap - 2
		if rlen > largest {
			return AckFrame{}, off, fmt.Errorf("%w: ACK range underflow", ErrMalformed)
		}
		ranges[i+1] = AckRange{Smallest: largest - rlen, Largest: largest}
		prev = largest - rlen
	}
	af := AckFrame{LargestAcked: v[0], Delay: v[1], Ranges: ranges}
	if typ == 3 {
		var v [3]uint64
		if err := parseValues(src, &off, v[:]); err != nil {
			return AckFrame{}, off, err
		}
		if counts == nil {
			counts = new(ECNCounts)
		}
		*counts = ECNCounts{v[0], v[1], v[2]}
		af.ECN = counts
	}
	return af, off, nil
}
func parseStream(src []byte, off int, typ uint64, borrow bool) (StreamFrame, int, error) {
	sid, e := parseVar(src, &off)
	if e != nil {
		return StreamFrame{}, off, e
	}
	f := StreamFrame{StreamID: sid, Fin: typ&1 != 0, Length: typ&2 != 0}
	if typ&4 != 0 {
		f.Offset, e = parseVar(src, &off)
		if e != nil {
			return StreamFrame{}, off, e
		}
	}
	n := len(src) - off
	if f.Length {
		l, e := parseVar(src, &off)
		if e != nil {
			return StreamFrame{}, off, e
		}
		n, e = checkedInt(l)
		if e != nil {
			return StreamFrame{}, off, e
		}
		if n > len(src)-off {
			return StreamFrame{}, off, ErrTruncated
		}
	}
	if f.Offset > MaxVarInt || uint64(n) > MaxVarInt-f.Offset {
		return StreamFrame{}, off, ErrValueRange
	}
	if borrow {
		f.Data = src[off : off+n : off+n]
	} else {
		f.Data = append([]byte(nil), src[off:off+n]...)
	}
	return f, off + n, nil
}
func parseFlow(src []byte, off int, typ uint64) (Frame, int, error) {
	parse := func() (uint64, error) {
		v, e := parseVar(src, &off)
		return v, e
	}
	switch typ {
	case 0x10:
		v, e := parse()
		return MaxDataFrame{v}, off, e
	case 0x11:
		a, e := parse()
		if e != nil {
			return nil, off, e
		}
		b, e := parse()
		return MaxStreamDataFrame{a, b}, off, e
	case 0x12, 0x13:
		v, e := parse()
		if e == nil && v > 1<<60 {
			e = ErrValueRange
		}
		return MaxStreamsFrame{Bidirectional: typ == 0x12, Maximum: v}, off, e
	case 0x14:
		v, e := parse()
		return DataBlockedFrame{v}, off, e
	case 0x15:
		a, e := parse()
		if e != nil {
			return nil, off, e
		}
		b, e := parse()
		return StreamDataBlockedFrame{a, b}, off, e
	case 0x16, 0x17:
		v, e := parse()
		if e == nil && v > 1<<60 {
			e = ErrValueRange
		}
		return StreamsBlockedFrame{Bidirectional: typ == 0x16, Limit: v}, off, e
	}
	return nil, off, ErrMalformed
}
func parseNewCID(src []byte, off int) (Frame, int, error) {
	a, e := parseVar(src, &off)
	if e != nil {
		return nil, off, e
	}
	b, e := parseVar(src, &off)
	if e != nil {
		return nil, off, e
	}
	if off >= len(src) {
		return nil, off, ErrTruncated
	}
	n := int(src[off])
	off++
	if n == 0 || n > MaxConnectionIDLen || len(src)-off < n+16 {
		return nil, off, ErrMalformed
	}
	cid := append([]byte(nil), src[off:off+n]...)
	off += n
	token := append([]byte(nil), src[off:off+16]...)
	off += 16
	if b > a {
		return nil, off, ErrMalformed
	}
	return NewConnectionIDFrame{a, b, cid, token}, off, nil
}
func parseClose(src []byte, off int, typ uint64) (Frame, int, error) {
	ec, e := parseVar(src, &off)
	if e != nil {
		return nil, off, e
	}
	f := ConnectionCloseFrame{Application: typ == 0x1d, ErrorCode: ec}
	if typ == 0x1c {
		f.OffendingFrameType, e = parseVar(src, &off)
		if e != nil {
			return nil, off, e
		}
	}
	n, e := parseVar(src, &off)
	if e != nil {
		return nil, off, e
	}
	ni, e := checkedInt(n)
	if e != nil {
		return nil, off, e
	}
	if ni > len(src)-off {
		return nil, off, ErrTruncated
	}
	f.Reason = append([]byte(nil), src[off:off+ni]...)
	if !utf8.Valid(f.Reason) {
		return nil, off, fmt.Errorf("%w: CONNECTION_CLOSE reason is not UTF-8", ErrMalformed)
	}
	off += ni
	return f, off, nil
}
