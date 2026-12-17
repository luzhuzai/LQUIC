package moqt

import (
	"fmt"
)

const (
	DatagramHasProperties   uint64 = 0x01
	DatagramEndOfGroup      uint64 = 0x02
	DatagramZeroObjectID    uint64 = 0x04
	DatagramDefaultPriority uint64 = 0x08
	DatagramStatus          uint64 = 0x20
	DatagramKnownFlags      uint64 = 0x2f
	StatusNormal            uint64 = 0
	StatusEndOfGroup        uint64 = 3
	StatusEndOfTrack        uint64 = 4
	StreamSubgroup          uint64 = 0x10
	StreamFetch             uint64 = 0x05
	StreamPadding           uint64 = 0x132B3E28
	DatagramPadding         uint64 = 0x132B3E29
)

// Object is the common object representation carried by datagrams and streams.
type Object struct {
	TrackAlias      uint64
	Location        Location
	SubgroupID      uint64
	Datagram        bool
	DefaultPriority bool
	FirstInSubgroup bool
	EndOfSubgroup   bool
	groupEndStream  bool
	// RangeEnd is zero for an actual object and one of FetchRange* for
	// a FETCH end-of-range indicator.
	RangeEnd   uint64
	Priority   uint8
	Status     *uint64
	Properties []KeyValue
	Payload    []byte
	EndOfGroup bool
}

func encodeObjectProperties(props []KeyValue) ([]byte, error) {
	b, err := EncodeProperties(props)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return nil, nil
	}
	out, err := appendVarint(nil, uint64(len(b)))
	if err != nil {
		return nil, err
	}
	return append(out, b...), nil
}

func decodeObjectProperties(src []byte, off *int) ([]KeyValue, error) {
	n, err := readVarint(src, off)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, fmt.Errorf("%w: empty properties block", ErrProtocol)
	}
	if n > uint64(len(src)-*off) || n > uint64(maxInt) {
		return nil, ErrTruncated
	}
	b, err := readFixed(src, off, int(n))
	if err != nil {
		return nil, err
	}
	return DecodeProperties(b)
}

// EncodeObjectDatagram serializes one draft-22 object. The first varint is the
// datagram's type/flags field as specified in Section 11.2.1.
func EncodeObjectDatagram(o Object, defaultPriority bool) ([]byte, error) {
	if o.Status != nil && (*o.Status != StatusNormal && *o.Status != StatusEndOfGroup && *o.Status != StatusEndOfTrack) {
		return nil, ErrProtocol
	}
	if o.Status != nil && len(o.Payload) != 0 {
		return nil, ErrProtocol
	}
	if o.Status != nil && *o.Status != StatusNormal && len(o.Properties) != 0 {
		return nil, ErrProtocol
	}
	if len(o.Payload) == 0 && o.Status == nil {
		return nil, fmt.Errorf("%w: empty datagram object requires status", ErrProtocol)
	}
	flags := uint64(0)
	if o.EndOfGroup {
		flags |= DatagramEndOfGroup
	}
	if o.Location.Object == 0 {
		flags |= DatagramZeroObjectID
	}
	if defaultPriority {
		flags |= DatagramDefaultPriority
	}
	if len(o.Properties) > 0 {
		flags |= DatagramHasProperties
	}
	if o.Status != nil {
		flags |= DatagramStatus
	}
	if flags&DatagramStatus != 0 && flags&DatagramEndOfGroup != 0 {
		return nil, ErrProtocol
	}
	b, err := appendVarint(nil, flags)
	if err != nil {
		return nil, err
	}
	b, err = appendVarint(b, o.TrackAlias)
	if err != nil {
		return nil, err
	}
	b, err = appendVarint(b, o.Location.Group)
	if err != nil {
		return nil, err
	}
	if flags&DatagramZeroObjectID == 0 {
		b, err = appendVarint(b, o.Location.Object)
		if err != nil {
			return nil, err
		}
	}
	if !defaultPriority {
		b = appendUint8(b, o.Priority)
	}
	if flags&DatagramHasProperties != 0 {
		p, e := encodeObjectProperties(o.Properties)
		if e != nil {
			return nil, e
		}
		b = append(b, p...)
	}
	if o.Status != nil {
		b, err = appendVarint(b, *o.Status)
		if err != nil {
			return nil, err
		}
	} else {
		b = append(b, o.Payload...)
	}
	return b, nil
}

func DecodeObjectDatagram(src []byte) (Object, error) {
	off := 0
	flags, err := readVarint(src, &off)
	if err != nil {
		return Object{}, err
	}
	if flags >= 128 || flags&^DatagramKnownFlags != 0 || flags&0x10 != 0 || flags&(DatagramStatus|DatagramEndOfGroup) == (DatagramStatus|DatagramEndOfGroup) {
		return Object{}, ErrProtocol
	}
	o := Object{Datagram: true, DefaultPriority: flags&DatagramDefaultPriority != 0}
	if o.TrackAlias, err = readVarint(src, &off); err != nil {
		return o, err
	}
	if o.Location.Group, err = readVarint(src, &off); err != nil {
		return o, err
	}
	if flags&DatagramZeroObjectID == 0 {
		if o.Location.Object, err = readVarint(src, &off); err != nil {
			return o, err
		}
	}
	if flags&DatagramDefaultPriority == 0 {
		b, e := readFixed(src, &off, 1)
		if e != nil {
			return o, e
		}
		o.Priority = b[0]
	} else {
		o.Priority = 128
	}
	if flags&DatagramHasProperties != 0 {
		o.Properties, err = decodeObjectProperties(src, &off)
		if err != nil {
			return o, err
		}
	}
	if flags&DatagramStatus != 0 {
		status, e := readVarint(src, &off)
		if e != nil {
			return o, e
		}
		if status != StatusNormal && status != StatusEndOfGroup && status != StatusEndOfTrack {
			return o, ErrProtocol
		}
		if len(o.Properties) > 0 && status != StatusNormal {
			return o, ErrProtocol
		}
		o.Status = &status
	} else {
		if off == len(src) {
			return o, fmt.Errorf("%w: empty datagram object must carry Normal status", ErrProtocol)
		}
		o.Payload = append([]byte(nil), src[off:]...)
		off = len(src)
	}
	o.EndOfGroup = o.EndOfGroup || flags&DatagramEndOfGroup != 0
	if off != len(src) {
		return o, ErrProtocol
	}
	return o, nil
}

type SubgroupHeader struct {
	TrackAlias      uint64
	GroupID         uint64
	SubgroupID      uint64
	SubgroupIDMode  uint8 // 0: zero, 1: first Object ID, 2: explicit
	Priority        uint8
	DefaultPriority bool
	Properties      bool
	EndOfGroup      bool
	FirstObject     bool
}

func (h SubgroupHeader) MarshalBinary() ([]byte, error) {
	if h.SubgroupIDMode > 2 {
		return nil, ErrProtocol
	}
	flags := StreamSubgroup | uint64(h.SubgroupIDMode)<<1
	if h.Properties {
		flags |= 1
	}
	if h.EndOfGroup {
		flags |= 8
	}
	if h.DefaultPriority {
		flags |= 0x20
	}
	if h.FirstObject {
		flags |= 0x40
	}
	b, err := appendVarint(nil, flags)
	if err != nil {
		return nil, err
	}
	b, err = appendVarint(b, h.TrackAlias)
	if err != nil {
		return nil, err
	}
	b, err = appendVarint(b, h.GroupID)
	if err != nil {
		return nil, err
	}
	if h.SubgroupIDMode == 2 {
		b, err = appendVarint(b, h.SubgroupID)
		if err != nil {
			return nil, err
		}
	}
	if !h.DefaultPriority {
		b = appendUint8(b, h.Priority)
	}
	return b, nil
}

func ParseSubgroupHeader(src []byte) (SubgroupHeader, int, error) {
	off := 0
	flags, err := readVarint(src, &off)
	if err != nil {
		return SubgroupHeader{}, 0, err
	}
	if flags >= 128 || flags&StreamSubgroup == 0 || flags&0x80 != 0 || (flags>>1)&3 == 3 {
		return SubgroupHeader{}, 0, ErrProtocol
	}
	h := SubgroupHeader{Properties: flags&1 != 0, SubgroupIDMode: uint8((flags >> 1) & 3), EndOfGroup: flags&8 != 0, DefaultPriority: flags&0x20 != 0, FirstObject: flags&0x40 != 0}
	if h.TrackAlias, err = readVarint(src, &off); err != nil {
		return h, 0, err
	}
	if h.GroupID, err = readVarint(src, &off); err != nil {
		return h, 0, err
	}
	if h.SubgroupIDMode == 2 {
		if h.SubgroupID, err = readVarint(src, &off); err != nil {
			return h, 0, err
		}
	}
	if !h.DefaultPriority {
		b, e := readFixed(src, &off, 1)
		if e != nil {
			return h, 0, e
		}
		h.Priority = b[0]
	}
	return h, off, nil
}

// SubgroupObject contains fields following the header. Object IDs use draft-22
// delta semantics: first Object ID is absolute; later IDs are previous+delta+1.
type SubgroupObject struct {
	IDDelta    uint64
	Properties []KeyValue
	Payload    []byte
	Status     *uint64
}

func (o SubgroupObject) MarshalBinary(header SubgroupHeader) ([]byte, error) {
	if o.Status != nil && (*o.Status != StatusNormal && *o.Status != StatusEndOfGroup && *o.Status != StatusEndOfTrack) {
		return nil, ErrProtocol
	}
	if o.Status != nil && len(o.Payload) != 0 {
		return nil, ErrProtocol
	}
	if o.Status != nil && *o.Status != StatusNormal && len(o.Properties) != 0 {
		return nil, ErrProtocol
	}
	b, err := appendVarint(nil, o.IDDelta)
	if err != nil {
		return nil, err
	}
	if header.Properties {
		if len(o.Properties) == 0 {
			b, err = appendVarint(b, 0)
			if err != nil {
				return nil, err
			}
		} else {
			p, e := encodeObjectProperties(o.Properties)
			if e != nil {
				return nil, e
			}
			b = append(b, p...)
		}
	} else if len(o.Properties) != 0 {
		return nil, ErrProtocol
	}
	length := uint64(len(o.Payload))
	if o.Status != nil {
		length = 0
	}
	if length == 0 && o.Status == nil {
		return nil, fmt.Errorf("%w: empty subgroup object requires status", ErrProtocol)
	}
	b, err = appendVarint(b, length)
	if err != nil {
		return nil, err
	}
	if o.Status != nil {
		b, err = appendVarint(b, *o.Status)
		if err != nil {
			return nil, err
		}
	} else {
		b = append(b, o.Payload...)
	}
	return b, nil
}

// ParseSubgroupObjects decodes the object sequence after a subgroup header.
// The caller must pass the full stream remainder, because payload size fields
// delimit each object. A zero payload length is followed by an Object Status.
func ParseSubgroupObjects(src []byte, header SubgroupHeader) ([]SubgroupObject, error) {
	off := 0
	var out []SubgroupObject
	for off < len(src) {
		o := SubgroupObject{}
		var err error
		o.IDDelta, err = readVarint(src, &off)
		if err != nil {
			return nil, err
		}
		if header.Properties {
			n, e := readVarint(src, &off)
			if e != nil {
				return nil, e
			}
			if n > uint64(len(src)-off) {
				return nil, ErrTruncated
			}
			if n > 0 {
				var b []byte
				b, e = readFixed(src, &off, int(n))
				if e != nil {
					return nil, e
				}
				o.Properties, e = DecodeProperties(b)
				if e != nil {
					return nil, e
				}
			}
		}
		n, err := readVarint(src, &off)
		if err != nil {
			return nil, err
		}
		if n == 0 {
			status, e := readVarint(src, &off)
			if e != nil {
				return nil, e
			}
			if status != StatusNormal && status != StatusEndOfGroup && status != StatusEndOfTrack {
				return nil, ErrProtocol
			}
			if len(o.Properties) > 0 && status != StatusNormal {
				return nil, ErrProtocol
			}
			o.Status = &status
		} else {
			if n > uint64(len(src)-off) {
				return nil, ErrTruncated
			}
			o.Payload, err = readFixed(src, &off, int(n))
			if err != nil {
				return nil, err
			}
			o.Payload = append([]byte(nil), o.Payload...)
		}
		out = append(out, o)
	}
	return out, nil
}

// FetchHeader encodes the request identifier on a Fetch data stream.
func EncodeFetchHeader(requestID uint64) ([]byte, error) {
	b, err := appendVarint(nil, StreamFetch)
	if err != nil {
		return nil, err
	}
	return appendVarint(b, requestID)
}

func DecodeFetchHeader(src []byte) (requestID uint64, n int, err error) {
	off := 0
	typ, err := readVarint(src, &off)
	if err != nil {
		return 0, 0, err
	}
	if typ != StreamFetch {
		return 0, 0, ErrProtocol
	}
	id, err := readVarint(src, &off)
	return id, off, err
}

func EncodePaddingStream(payload []byte) ([]byte, error) {
	for _, b := range payload {
		if b != 0 {
			return nil, ErrProtocol
		}
	}
	out, err := appendVarint(nil, StreamPadding)
	if err != nil {
		return nil, err
	}
	return append(out, payload...), nil
}

func EncodePaddingDatagram(payload []byte) ([]byte, error) {
	for _, b := range payload {
		if b != 0 {
			return nil, ErrProtocol
		}
	}
	out, err := appendVarint(nil, DatagramPadding)
	if err != nil {
		return nil, err
	}
	return append(out, payload...), nil
}

// NextObjectID applies the subgroup delta rule with overflow checks.
func NextObjectID(previous uint64, delta uint64, first bool) (uint64, error) {
	if first {
		return delta, nil
	}
	if previous == ^uint64(0) || delta > ^uint64(0)-previous-1 {
		return 0, ErrProtocol
	}
	return previous + delta + 1, nil
}
