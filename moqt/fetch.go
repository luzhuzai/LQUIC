package moqt

import (
	"bytes"
	"errors"
	"fmt"
	"io"
)

const (
	FetchRangeNonexistent uint64 = 0x8c
	FetchRangeUnknown     uint64 = 0x10c
	FetchRangeTimedOut    uint64 = 0x20c

	// These are local resource limits, independent of the vi64 wire format.
	maxStreamPayload = 64 << 20
	maxStreamObjects = 1 << 16
)

type fetchState struct {
	descending                            bool
	hasLocation, hasPriority, hasSubgroup bool
	location                              Location
	subgroup                              uint64
	priority                              uint8
}

func (s *fetchState) advance(o Object) error {
	if s.hasLocation {
		prev, next := s.location, o.Location
		if prev.Group == next.Group && next.Object <= prev.Object ||
			prev.Group != next.Group && (next.Group < prev.Group) != s.descending {
			return fmt.Errorf("%w: invalid FETCH order", ErrProtocol)
		}
	}
	s.location, s.hasLocation = o.Location, true
	if o.RangeEnd == 0 {
		s.hasPriority, s.priority = true, o.Priority
		s.hasSubgroup, s.subgroup = !o.Datagram, o.SubgroupID
	}
	return nil
}

func isRangeEnd(v uint64) bool {
	return v == FetchRangeNonexistent || v == FetchRangeUnknown || v == FetchRangeTimedOut
}

// EncodeFetchObjects serializes the part of a draft-22 FETCH stream following
// its FETCH_HEADER. Group order changes only the group delta direction.
func EncodeFetchObjects(objects []Object, descending bool) ([]byte, error) {
	if len(objects) > maxStreamObjects {
		return nil, ErrProtocol
	}
	s := fetchState{descending: descending}
	var b []byte
	for _, o := range objects {
		if len(o.Payload) > maxStreamPayload-len(b) {
			return nil, ErrProtocol
		}
		var err error
		b, err = s.appendObject(b, o)
		if err != nil {
			return nil, err
		}
		if len(b) > maxStreamPayload {
			return nil, ErrProtocol
		}
	}
	return b, nil
}

func (s *fetchState) appendObject(b []byte, o Object) ([]byte, error) {
	prev := *s
	if err := s.advance(o); err != nil {
		return nil, err
	}
	if o.RangeEnd != 0 {
		if !isRangeEnd(o.RangeEnd) || len(o.Payload) > 0 || len(o.Properties) > 0 || o.Status != nil {
			return nil, ErrProtocol
		}
		b, _ = appendVarint(b, o.RangeEnd)
		return o.Location.appendTo(b)
	}
	if o.Status != nil && *o.Status != StatusNormal {
		return nil, ErrProtocol
	}
	var flags uint64
	group, object := o.Location.Group, o.Location.Object
	if !prev.hasLocation || group != prev.location.Group {
		flags |= 0x0c
		if prev.hasLocation {
			if s.descending {
				group = prev.location.Group - group - 1
			} else {
				group -= prev.location.Group + 1
			}
		}
	} else if object -= prev.location.Object; object != 1 {
		flags |= 0x04
	}
	switch {
	case o.Datagram:
		flags |= 0x40
	case o.SubgroupID == 0:
	case prev.hasSubgroup && o.SubgroupID == prev.subgroup:
		flags |= 1
	case prev.hasSubgroup && o.SubgroupID == prev.subgroup+1:
		flags |= 2
	default:
		flags |= 3
	}
	if !prev.hasPriority || o.Priority != prev.priority {
		flags |= 0x10
	}
	if len(o.Properties) > 0 {
		flags |= 0x20
	}
	b = append(b, byte(flags))
	if flags&8 != 0 {
		b, _ = appendVarint(b, group)
	}
	if flags&3 == 3 {
		b, _ = appendVarint(b, o.SubgroupID)
	}
	if flags&4 != 0 {
		b, _ = appendVarint(b, object)
	}
	if flags&0x10 != 0 {
		b = append(b, o.Priority)
	}
	if flags&0x20 != 0 {
		p, err := encodeObjectProperties(o.Properties)
		if err != nil {
			return nil, err
		}
		b = append(b, p...)
	}
	return appendLengthPrefixed(b, o.Payload)
}

func readStreamBlob(r io.Reader) ([]byte, error) {
	n, err := readStreamVarint(r)
	if err != nil {
		return nil, err
	}
	if n > maxStreamPayload {
		return nil, fmt.Errorf("%w: object exceeds receive limit", ErrProtocol)
	}
	// Read only the bytes that actually arrive. A claimed length alone
	// must not reserve an entire object on each idle stream.
	b, err := io.ReadAll(io.LimitReader(r, int64(n)))
	if err == nil && uint64(len(b)) != n {
		err = ErrTruncated
	}
	return b, err
}

func (s *fetchState) readObject(r io.Reader, flags uint64) (Object, error) {
	var o Object
	var err error
	if flags >= 128 {
		if !isRangeEnd(flags) {
			return o, ErrProtocol
		}
		o.RangeEnd = flags
		if o.Location.Group, err = readStreamVarint(r); err != nil {
			return o, err
		}
		if o.Location.Object, err = readStreamVarint(r); err != nil {
			return o, err
		}
		return o, s.advance(o)
	}
	if !s.hasLocation && flags&0x0c != 0x0c {
		return o, ErrProtocol
	}
	o.Location.Group = s.location.Group
	if flags&8 != 0 {
		delta, err := readStreamVarint(r)
		if err != nil {
			return o, err
		}
		switch {
		case !s.hasLocation:
			o.Location.Group = delta
		case s.descending:
			if delta >= s.location.Group {
				return o, ErrProtocol
			}
			o.Location.Group = s.location.Group - delta - 1
		default:
			o.Location.Group, err = NextObjectID(s.location.Group, delta, false)
			if err != nil {
				return o, err
			}
		}
	}
	o.Datagram = flags&0x40 != 0
	if !o.Datagram {
		switch flags & 3 {
		case 1, 2:
			if !s.hasSubgroup || flags&3 == 2 && s.subgroup == MaxVarInt {
				return o, ErrProtocol
			}
			o.SubgroupID = s.subgroup + (flags & 3) - 1
		case 3:
			if o.SubgroupID, err = readStreamVarint(r); err != nil {
				return o, err
			}
		}
	}
	if flags&4 != 0 {
		delta, err := readStreamVarint(r)
		if err != nil {
			return o, err
		}
		if flags&8 != 0 {
			o.Location.Object = delta
		} else {
			if delta > MaxVarInt-s.location.Object {
				return o, ErrProtocol
			}
			o.Location.Object = s.location.Object + delta
		}
	} else if o.Location.Object, err = NextObjectID(s.location.Object, 0, false); err != nil {
		return o, err
	}
	if flags&0x10 != 0 {
		var p [1]byte
		if _, err = io.ReadFull(r, p[:]); err != nil {
			return o, err
		}
		o.Priority = p[0]
	} else {
		if !s.hasPriority {
			return o, ErrProtocol
		}
		o.Priority = s.priority
	}
	if flags&0x20 != 0 {
		b, e := readStreamBlob(r)
		if e != nil {
			return o, e
		}
		if len(b) == 0 {
			return o, ErrProtocol
		}
		if o.Properties, err = DecodeProperties(b); err != nil {
			return o, err
		}
	}
	if o.Payload, err = readStreamBlob(r); err != nil {
		return o, err
	}
	return o, s.advance(o)
}

// ParseFetchObjects decodes a complete FETCH stream after its header.
// An empty stream body denotes a successful response with no matching objects.
func ParseFetchObjects(b []byte, descending bool) ([]Object, error) {
	if len(b) > maxStreamPayload {
		return nil, ErrProtocol
	}
	r := bytes.NewReader(b)
	s := fetchState{descending: descending}
	var out []Object
	for r.Len() > 0 {
		if len(out) >= maxStreamObjects {
			return nil, ErrProtocol
		}
		flags, err := readStreamVarint(r)
		if err != nil {
			return nil, ErrTruncated
		}
		o, err := s.readObject(r, flags)
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, ErrTruncated
		}
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, nil
}
