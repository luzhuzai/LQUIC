package recovery

// FrameSet keeps a single retransmission obligation in the packet itself.
// A frame is an opaque non-nil transport value. Only a packed packet needs
// separate storage. The zero value represents an empty packet.
type FrameSet struct {
	slot [1]any
}

// A packet can pack up to 12 frames in the transport's regular build path.
// Use fixed arrays for those sizes to avoid boxing a second slice header.
// Unused tail slots stay nil when some frames require no retransmission.
type packedFrames interface{ values() []any }
type group2 [2]any
type group3 [3]any
type group4 [4]any
type group5 [5]any
type group6 [6]any
type group7 [7]any
type group8 [8]any
type group9 [9]any
type group10 [10]any
type group11 [11]any
type group12 [12]any
type largeGroup []any

func (a *group2) values() []any    { return a[:] }
func (a *group3) values() []any    { return a[:] }
func (a *group4) values() []any    { return a[:] }
func (a *group5) values() []any    { return a[:] }
func (a *group6) values() []any    { return a[:] }
func (a *group7) values() []any    { return a[:] }
func (a *group8) values() []any    { return a[:] }
func (a *group9) values() []any    { return a[:] }
func (a *group10) values() []any   { return a[:] }
func (a *group11) values() []any   { return a[:] }
func (a *group12) values() []any   { return a[:] }
func (a largeGroup) values() []any { return a }

// OneFrame records an individual non-nil value without allocating a list.
func OneFrame(frame any) FrameSet {
	return FrameSet{slot: [1]any{frame}}
}

// Expand converts a singleton to a packed packet and returns the remaining
// limit-1 slots. Fill a contiguous prefix with non-nil frame values.
func (s *FrameSet) Expand(limit int) []any {
	var g packedFrames
	switch limit {
	case 2:
		g = new(group2)
	case 3:
		g = new(group3)
	case 4:
		g = new(group4)
	case 5:
		g = new(group5)
	case 6:
		g = new(group6)
	case 7:
		g = new(group7)
	case 8:
		g = new(group8)
	case 9:
		g = new(group9)
	case 10:
		g = new(group10)
	case 11:
		g = new(group11)
	case 12:
		g = new(group12)
	default:
		g = make(largeGroup, limit)
	}
	slots := g.values()
	slots[0] = s.slot[0]
	s.slot[0] = g
	return slots[1:]
}

func (s FrameSet) Empty() bool { return s.slot[0] == nil }

// Single returns the one obligation stored directly in a packet, or nil
// for an empty or packed packet.
func (s FrameSet) Single() any {
	if _, ok := s.slot[0].(packedFrames); ok {
		return nil
	}
	return s.slot[0]
}

// Values borrows the packet's storage. Do not retain the view when the
// containing packet can be cleared or moved within the flight history.
func (s *FrameSet) Values() []any {
	if s.Empty() {
		return nil
	}
	g, ok := s.slot[0].(packedFrames)
	if !ok {
		return s.slot[:]
	}
	slots := g.values()
	for len(slots) > 0 && slots[len(slots)-1] == nil {
		slots = slots[:len(slots)-1]
	}
	return slots
}

// rewrite preserves order and releases a packed list as soon as at
// most one obligation survives. An empty set cannot retain a payload.
func (s *FrameSet) rewrite(edit func(any) any) {
	old := s.Values()
	kept := old[:0]
	for _, f := range old {
		if v := edit(f); v != nil {
			kept = append(kept, v)
		}
	}
	clear(old[len(kept):])
	switch len(kept) {
	case 0:
		*s = FrameSet{}
	case 1:
		*s = OneFrame(kept[0])
	}
}
