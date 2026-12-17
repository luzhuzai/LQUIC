package wire

import (
	"encoding/binary"
	"fmt"
)

// ParseHeader parses a QUIC invariant header. shortDCIDLen is required for a
// short header because short-header destination CID length is connection state.
// The returned PacketLen identifies this packet's boundary for long headers;
// for short headers it is len(src). Header protection is not removed here.
func ParseHeader(src []byte, shortDCIDLen int) (Header, int, error) {
	h, n, err := ParseHeaderView(src, shortDCIDLen)
	if err == nil && h.Form == ShortHeader {
		h.DestConnID = append([]byte(nil), h.DestConnID...)
	}
	return h, n, err
}

// ParseHeaderView borrows only the short DCID for the duration of input
// processing. Callers retaining a route must copy that field first.
func ParseHeaderView(src []byte, shortDCIDLen int) (Header, int, error) {
	var h Header
	if len(src) < 1 {
		return h, 0, ErrTruncated
	}
	first := src[0]
	h.FirstByte = first
	if first&0x80 == 0 {
		if shortDCIDLen < 0 || shortDCIDLen > MaxConnectionIDLen {
			return h, 0, fmt.Errorf("%w: short destination CID length", ErrValueRange)
		}
		if len(src) < 1+shortDCIDLen {
			return h, 0, ErrTruncated
		}
		h.Form, h.Type = ShortHeader, PacketOneRTT
		h.DestConnID = src[1 : 1+shortDCIDLen : 1+shortDCIDLen]
		h.PacketLen = len(src)
		return h, 1 + shortDCIDLen, nil
	}
	if len(src) < 5 {
		return h, 0, ErrTruncated
	}
	h.Form = LongHeader
	h.Version = Version(binary.BigEndian.Uint32(src[1:5]))
	off := 5
	dcid, err := parseCID(src, &off)
	if err != nil {
		return h, 0, err
	}
	scid, err := parseCID(src, &off)
	if err != nil {
		return h, 0, err
	}
	h.DestConnID, h.SrcConnID = dcid, scid
	if h.Version == VersionNegotiation {
		h.Type = PacketVersionNegotiation
		if (len(src)-off)%4 != 0 {
			return Header{}, 0, fmt.Errorf("%w: version list is not 32-bit aligned", ErrMalformed)
		}
		if len(src)-off == 0 {
			return Header{}, 0, fmt.Errorf("%w: empty version list", ErrMalformed)
		}
		h.VersionList = make([]Version, 0, (len(src)-off)/4)
		for off < len(src) {
			h.VersionList = append(h.VersionList, Version(binary.BigEndian.Uint32(src[off:off+4])))
			off += 4
		}
		h.PacketLen = len(src)
		return h, off, nil
	}
	if first&0x40 == 0 {
		return Header{}, 0, fmt.Errorf("%w: long-header fixed bit is zero", ErrMalformed)
	}
	if h.Version != Version1 && h.Version != Version2 {
		return Header{}, 0, fmt.Errorf("%w: unsupported QUIC version 0x%08x", ErrMalformed, uint32(h.Version))
	}
	typ := (first >> 4) & 0x03
	if h.Version == Version2 { // RFC 9369 maps the type bits differently.
		switch typ {
		case 0:
			h.Type = PacketRetry
		case 1:
			h.Type = PacketInitial
		case 2:
			h.Type = PacketZeroRTT
		case 3:
			h.Type = PacketHandshake
		}
	} else {
		switch typ {
		case 0:
			h.Type = PacketInitial
		case 1:
			h.Type = PacketZeroRTT
		case 2:
			h.Type = PacketHandshake
		case 3:
			h.Type = PacketRetry
		}
	}
	if h.Type == PacketRetry {
		if len(src)-off < 16 {
			return Header{}, 0, ErrTruncated
		}
		h.Token = append([]byte(nil), src[off:len(src)-16]...)
		copy(h.RetryIntegrityTag[:], src[len(src)-16:])
		h.PacketLen = len(src)
		return h, len(src), nil
	}
	if h.Type == PacketInitial {
		tokenLen, e := parseVar(src, &off)
		if e != nil {
			return Header{}, 0, e
		}
		n, e := checkedInt(tokenLen)
		if e != nil {
			return Header{}, 0, e
		}
		if n > len(src)-off {
			return Header{}, 0, ErrTruncated
		}
		h.Token = append([]byte(nil), src[off:off+n]...)
		off += n
	}
	length, err := parseVar(src, &off)
	if err != nil {
		return Header{}, 0, err
	}
	h.Length = length
	if length == 0 {
		return Header{}, 0, fmt.Errorf("%w: protected long-header packet has no packet number", ErrMalformed)
	}
	if length > uint64(len(src)-off) {
		return Header{}, 0, ErrTruncated
	}
	packetLen, err := checkedInt(uint64(off) + length)
	if err != nil {
		return Header{}, 0, err
	}
	h.PacketLen = packetLen
	return h, off, nil
}

func parseCID(src []byte, off *int) ([]byte, error) {
	if *off >= len(src) {
		return nil, ErrTruncated
	}
	n := int(src[*off])
	(*off)++
	if n > MaxConnectionIDLen {
		return nil, fmt.Errorf("%w: connection ID length %d", ErrValueRange, n)
	}
	if n > len(src)-*off {
		return nil, ErrTruncated
	}
	cid := append([]byte(nil), src[*off:*off+n]...)
	*off += n
	return cid, nil
}

// EncodeHeader encodes invariant fields. For long protected packets Length must
// include the packet number and protected payload; the caller appends those bytes.
// For Retry, Token and RetryIntegrityTag are emitted as the opaque suffix.
func EncodeHeader(h Header) ([]byte, error) {
	return EncodeHeaderInto(nil, h)
}

// EncodeHeaderInto reuses dst for a short header. Long headers keep their
// independent storage because their variable fields can exceed dst.
func EncodeHeaderInto(dst []byte, h Header) ([]byte, error) {
	if len(h.DestConnID) > MaxConnectionIDLen || len(h.SrcConnID) > MaxConnectionIDLen {
		return nil, ErrValueRange
	}
	if h.Form == ShortHeader {
		if h.PacketNumberLen < 1 || h.PacketNumberLen > 4 {
			return nil, fmt.Errorf("%w: packet number length must be 1..4", ErrValueRange)
		}
		first := byte(0x40)
		if h.PacketNumberLen >= 1 && h.PacketNumberLen <= 4 {
			first |= byte(h.PacketNumberLen - 1)
		}
		out := append(dst[:0], first)
		out = append(out, h.DestConnID...)
		return out, nil
	}
	if h.Form != LongHeader {
		return nil, ErrMalformed
	}
	if h.Version != Version1 && h.Version != Version2 && h.Version != VersionNegotiation {
		return nil, fmt.Errorf("%w: unsupported QUIC version 0x%08x", ErrMalformed, uint32(h.Version))
	}
	if h.Type == PacketVersionNegotiation || h.Version == VersionNegotiation {
		// Set the fixed bit as recommended for protocols that share a UDP port.
		out := []byte{0xc0, 0, 0, 0, 0}
		out = appendCID(out, h.DestConnID)
		out = appendCID(out, h.SrcConnID)
		if len(h.VersionList) == 0 {
			return nil, fmt.Errorf("%w: empty version list", ErrMalformed)
		}
		for _, v := range h.VersionList {
			var b [4]byte
			binary.BigEndian.PutUint32(b[:], uint32(v))
			out = append(out, b[:]...)
		}
		return out, nil
	}
	typ, ok := typeBits(h.Version, h.Type)
	if !ok {
		return nil, fmt.Errorf("%w: packet type for version", ErrMalformed)
	}
	first := byte(0xc0) | typ<<4
	if h.PacketNumberLen >= 1 && h.PacketNumberLen <= 4 {
		first |= byte(h.PacketNumberLen - 1)
	}
	out := []byte{first, byte(uint32(h.Version) >> 24), byte(uint32(h.Version) >> 16), byte(uint32(h.Version) >> 8), byte(h.Version)}
	out = appendCID(out, h.DestConnID)
	out = appendCID(out, h.SrcConnID)
	if h.Type == PacketRetry {
		out = append(out, h.Token...)
		out = append(out, h.RetryIntegrityTag[:]...)
		return out, nil
	}
	if h.PacketNumberLen < 1 || h.PacketNumberLen > 4 {
		return nil, fmt.Errorf("%w: packet number length must be 1..4", ErrValueRange)
	}
	if h.Length < uint64(h.PacketNumberLen) {
		return nil, ErrValueRange
	}
	if h.Type == PacketInitial {
		var err error
		out, err = appendVar(out, uint64(len(h.Token)))
		if err != nil {
			return nil, err
		}
		out = append(out, h.Token...)
	}
	var err error
	out, err = appendVar(out, h.Length)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func appendCID(dst, cid []byte) []byte { dst = append(dst, byte(len(cid))); return append(dst, cid...) }
func typeBits(v Version, t PacketType) (byte, bool) {
	if t == PacketRetry {
		if v == Version2 {
			return 0, true
		}
		return 3, true
	}
	if t == PacketInitial {
		if v == Version2 {
			return 1, true
		}
		return 0, true
	}
	if t == PacketZeroRTT {
		if v == Version2 {
			return 2, true
		}
		return 1, true
	}
	if t == PacketHandshake {
		if v == Version2 {
			return 3, true
		}
		return 2, true
	}
	return 0, false
}
