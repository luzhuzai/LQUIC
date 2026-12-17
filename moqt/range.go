package moqt

import (
	"errors"
	"slices"
)

var (
	ErrTrackNotFound = errors.New("moqt: track not found")
	ErrInvalidRange  = errors.New("moqt: invalid location range")
)

// EncodeLocationFilter selects an inclusive absolute range. A nil end means
// open-ended for subscriptions and through the largest object for FETCH.
func EncodeLocationFilter(start Location, end *Location) (Parameter, error) {
	form := byte(2)
	if end != nil {
		if locationCmp(start, *end) > 0 {
			return Parameter{}, ErrInvalidRange
		}
		form = 4
	}
	b, err := start.appendTo([]byte{form})
	if err != nil {
		return Parameter{}, err
	}
	if end != nil {
		b, _ = appendVarint(b, end.Group-start.Group)
		b, _ = appendVarint(b, end.Object)
	}
	return Parameter{Type: 0x21, Value: b}, nil
}

// resolveRange applies draft-22 section 9.20.9, including saturation of
// relative start groups and checked addition of EndGroupDelta.
func resolveRange(params []Parameter, largest *Location) (start Location, end *Location, err error) {
	for _, p := range params {
		if p.Type != 0x21 {
			continue
		}
		off := 0
		read := func() uint64 {
			if err != nil {
				return 0
			}
			var v uint64
			v, err = readVarint(p.Value, &off)
			return v
		}
		form := read()
		switch form {
		case 0:
		case 1:
			n := read()
			if largest != nil {
				if n == 0 {
					start.Group = largest.Group
					if start.Group < MaxVarInt {
						start.Group++
					}
				} else if largest.Group >= n-1 {
					start.Group = largest.Group - (n - 1)
				}
			}
		case 2, 3, 4:
			start.Group = read()
			start.Object = read()
			if form > 2 {
				d := read()
				if d > MaxVarInt-start.Group {
					return start, nil, ErrProtocol
				}
				end = &Location{Group: start.Group + d, Object: MaxVarInt}
				if form == 4 {
					end.Object = read()
				}
			}
		case 5:
			if largest != nil {
				start = *largest
				if start.Object < MaxVarInt {
					start.Object++
				} else if start.Group < MaxVarInt {
					start.Group++
					start.Object = 0
				} else {
					return start, nil, ErrInvalidRange
				}
			}
		default:
			return start, nil, ErrProtocol
		}
		if err != nil {
			return start, nil, err
		}
		if off != len(p.Value) {
			return start, nil, ErrProtocol
		}
		if end != nil && locationCmp(start, *end) > 0 {
			return start, nil, ErrInvalidRange
		}
	}
	return
}

// Fetch returns a consistent, immutable snapshot in delivery order. A slice
// with no objects is valid when a requested interval contains only a gap.
func (b *Broker) Fetch(name TrackName, start Location, end *Location, descending bool) (MessageFields, []Object, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return fetchLocked(b.tracks[name.key()], start, end, descending)
}

func fetchLocked(t *Track, start Location, end *Location, descending bool) (MessageFields, []Object, error) {
	var f MessageFields
	if t == nil {
		return f, nil, ErrTrackNotFound
	}
	if t.Largest == nil || locationCmp(start, *t.Largest) > 0 || end != nil && locationCmp(start, *end) > 0 {
		return f, nil, ErrInvalidRange
	}
	f.EndLocation = *t.Largest
	if end != nil && locationCmp(*end, *t.Largest) < 0 {
		f.EndLocation = *end
	}
	f.EndOfTrack = t.Ended && f.EndLocation == *t.Largest
	f.TrackProperties = cloneKVs(t.Properties)
	compare := func(o Object, l Location) int { return locationCmp(o.Location, l) }
	lo, _ := slices.BinarySearchFunc(t.Objects, start, compare)
	hi, found := slices.BinarySearchFunc(t.Objects, f.EndLocation, compare)
	if found {
		hi++
	}
	var out []Object
	for _, o := range t.Objects[lo:hi] {
		if o.Status != nil && *o.Status != StatusNormal {
			continue
		}
		o.Status = nil
		out = append(out, cloneObject(o))
	}
	if descending {
		// Reverse only the groups. Object IDs remain increasing in each.
		slices.Reverse(out)
		for i := 0; i < len(out); {
			j := i + 1
			for j < len(out) && out[j].Location.Group == out[i].Location.Group {
				j++
			}
			slices.Reverse(out[i:j])
			i = j
		}
	}
	return f, out, nil
}
