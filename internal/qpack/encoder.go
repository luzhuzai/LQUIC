package qpack

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"sync"
)

type section struct {
	required uint64
	// FIFO eviction stops at the oldest referenced entry. No per-line
	// reference counts are needed to protect the rest of this section.
	oldest uint64
}

// Most streams have one dynamic field section waiting for acknowledgment.
// The map holds its bounds directly. Only overlapping sections need a FIFO.
type sectionQueue struct {
	section
	more *[]section
}

// Encoder tracks one peer's table and outstanding field sections.
type Encoder struct {
	sendMu                                  sync.Mutex
	mu                                      sync.Mutex
	table                                   dynamicTable
	maxEntries, maxBlocked, known           uint64
	pending                                 map[uint64]sectionQueue
	sections                                int
	instructions                            io.Writer
	capacityLimit, blockedLimit, fieldLimit uint64
	neverIndex                              map[string]struct{}
}

func NewEncoder(instructions io.Writer) *Encoder {
	return NewEncoderWithLimits(instructions, MaxTableCapacity, MaxBlockedStreams, MaxFieldSectionSize, nil)
}

// NewEncoderWithLimits constrains the local table even if the peer offers a
// larger one. The peer's advertised maximum still determines the modulo range.
func NewEncoderWithLimits(instructions io.Writer, capacity, blocked, fieldSize uint64, sensitive []string) *Encoder {
	e := &Encoder{
		instructions: instructions, pending: make(map[uint64]sectionQueue),
		capacityLimit: min(capacity, MaxTableCapacity), blockedLimit: min(blocked, MaxBlockedStreams),
		fieldLimit: min(fieldSize, MaxFieldSectionSize),
		neverIndex: make(map[string]struct{}, len(sensitive)),
	}
	for _, name := range sensitive {
		e.neverIndex[strings.ToLower(name)] = struct{}{}
	}
	return e
}

// RFC 9204 §2.1.3. Avoid partially written instructions by limiting the
// batch to the currently available stream and connection flow-control
// credit. Plain writers (including in-memory codecs) have no QUIC budget.
func (e *Encoder) instructionBudget() uint64 {
	if w, ok := e.instructions.(interface{ AvailableCredit() uint64 }); ok {
		return w.AvailableCredit()
	}
	return maxInt
}

// Configure applies the peer's first SETTINGS. Until it arrives, the encoder
// emits only static and literal representations.
func (e *Encoder) Configure(capacity, blocked uint64) error {
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	e.mu.Lock()
	e.maxEntries = capacity / 32
	e.maxBlocked = min(blocked, e.blockedLimit)
	chosen := min(capacity, e.capacityLimit)
	setCapacity := appendInt(nil, 0x20, 5, chosen)
	if uint64(len(setCapacity)) > e.instructionBudget() {
		chosen = 0
	}
	e.table.resize(chosen)
	e.mu.Unlock()
	if chosen < 32 {
		return nil
	}
	return writeAll(e.instructions, setCapacity)
}

func (e *Encoder) ConsumeDecoder(stream io.Reader) error {
	// Critical streams live for the entire connection. Large literals use io.ReadFull.
	r := bufio.NewReaderSize(stream, 256)
	for {
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		bits := uint(6)
		if b&0x80 != 0 {
			bits = 7
		}
		v, err := readInt(r, b, bits)
		if err != nil {
			return err
		}
		if err = e.feedback(b, v); err != nil {
			return err
		}
	}
}

func (e *Encoder) feedback(b byte, v uint64) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	switch {
	case b&0x80 != 0: // acknowledge oldest outstanding dynamic section
		q, ok := e.pending[v]
		if !ok {
			return errors.New("qpack: section acknowledgment for unknown stream")
		}
		e.known = max(e.known, q.required)
		e.sections--
		if q.more == nil {
			delete(e.pending, v)
		} else {
			rest := *q.more
			q.section = rest[0]
			if len(rest) == 1 {
				q.more = nil
			} else {
				*q.more = rest[1:]
			}
			e.pending[v] = q
		}
	case b&0x40 != 0:
		if q, ok := e.pending[v]; ok {
			e.sections--
			if q.more != nil {
				e.sections -= len(*q.more)
			}
			delete(e.pending, v)
		}
	default:
		if v == 0 || v > e.table.inserted-e.known {
			return errors.New("qpack: invalid insert count increment")
		}
		e.known += v
	}
	return nil
}

// CheckFieldSectionSize validates a prospective section without mutating
// compression state or consuming an HTTP/3 push identifier.
func (e *Encoder) CheckFieldSectionSize(fields []HeaderField, limit uint64) error {
	var size uint64
	for _, f := range fields {
		size += f.size()
		if size > limit || size > e.fieldLimit {
			return ErrFieldSectionSize
		}
	}
	return nil
}

// Encode emits any necessary insertions before returning the field section.
// Instruction writes are serialized independently from decoder feedback.
func (e *Encoder) Encode(streamID uint64, fields []HeaderField, limit uint64) ([]byte, error) {
	if err := e.CheckFieldSectionSize(fields, limit); err != nil {
		return nil, err
	}
	if e.capacityLimit < 32 {
		// The local limit prevents all inserts, including after SETTINGS.
		static := Encoder{neverIndex: e.neverIndex}
		block, _ := static.encode(streamID, fields)
		return block, nil
	}
	e.sendMu.Lock()
	defer e.sendMu.Unlock()
	e.mu.Lock()
	block, updates := e.encode(streamID, fields)
	e.mu.Unlock()
	if err := writeAll(e.instructions, updates); err != nil {
		return nil, err
	}
	return block, nil
}

func (e *Encoder) referenceLimits(streamID uint64) (uint64, bool) {
	// Unconfirmed inserts are never evictable, even if no field section
	// refers to them. Outstanding references can protect older entries.
	evictBefore := e.known
	var blocked uint64
	var alreadyBlocked bool
	for id, q := range e.pending {
		evictBefore = min(evictBefore, q.oldest)
		isBlocked := q.required > e.known
		if q.more != nil {
			for _, s := range *q.more {
				evictBefore = min(evictBefore, s.oldest)
				isBlocked = isBlocked || s.required > e.known
			}
		}
		if isBlocked {
			blocked++
			alreadyBlocked = alreadyBlocked || id == streamID
		}
	}
	return evictBefore, alreadyBlocked || blocked < e.maxBlocked

}
func (e *Encoder) encode(streamID uint64, fields []HeaderField) ([]byte, []byte) {
	base := e.table.inserted
	current := section{oldest: maxInt}
	// A hit on an acknowledged entry needs neither eviction nor an
	// additional blocked stream. Scan the pending sections lazily.
	var evictBefore uint64
	var checkedLimits, canBlock bool
	// Limit sender memory even when the peer never acknowledges its sections.
	dynamic := e.sections < 256 && e.table.capacity >= 32
	var budget uint64
	checkedBudget := false
	// Reserve the common two-byte prefix. Longer prefixed integers
	// are encoded separately when the base or required count is large.
	lines := make([]byte, 2, 2+min(len(fields), 64))
	var updates []byte
	for _, f := range fields {
		switch f.Name {
		case "authorization", "proxy-authorization", "cookie", "set-cookie",
			"authentication-info", "proxy-authentication-info", "x-api-key", "x-auth-token":
			f.NeverIndex = true
		case ":path", "referer", "location":
			// Query strings often carry signed URL credentials.
			f.NeverIndex = f.NeverIndex || strings.Contains(f.Value, "?")
		}
		if _, sensitive := e.neverIndex[f.Name]; sensitive {
			f.NeverIndex = true
		}
		if i, ok := staticFields[f]; ok {
			lines = appendInt(lines, 0xc0, 6, i)
			continue
		}
		name, static := staticNames[f.Name]
		if dynamic && !f.NeverIndex {
			abs, found := e.table.lookup(f)
			if !checkedLimits && (!found || abs >= e.known) {
				evictBefore, canBlock = e.referenceLimits(streamID)
				checkedLimits = true
			}
			// appendString never outputs more than the raw string plus
			// its prefixed length. The 32-byte accounting overhead also
			// covers the instruction prefix and static name index.
			insert := !found && e.table.canInsert(f, min(evictBefore, current.oldest))
			if insert && !checkedBudget {
				budget = e.instructionBudget()
				checkedBudget = true
			}
			if insert && f.size() <= budget {
				before := len(updates)
				if static {
					updates = appendInt(updates, 0xc0, 6, name)
				} else {
					updates = appendString(updates, 0x40, 5, f.Name)
				}
				updates = appendString(updates, 0, 7, f.Value)
				budget -= uint64(len(updates) - before)
				abs = e.table.inserted
				_ = e.table.insert(f) // canInsert checked size and eviction
				found = true
			}
			if found && (abs < e.known || canBlock) {
				current.oldest = min(current.oldest, abs)
				current.required = max(current.required, abs+1)
				if abs < base {
					lines = appendInt(lines, 0x80, 6, base-abs-1)
				} else {
					lines = appendInt(lines, 0x10, 4, abs-base)
				}
				continue
			}
		}
		never := byte(0)
		if f.NeverIndex {
			never = 1
		}
		if static {
			lines = appendInt(lines, 0x50|never<<5, 4, name)
		} else {
			lines = appendString(lines, 0x20|never<<4, 3, f.Name)
		}
		lines = appendString(lines, 0, 7, f.Value)
	}
	if current.required == 0 {
		return lines, updates
	}
	if q, ok := e.pending[streamID]; !ok {
		e.pending[streamID] = sectionQueue{section: current}
	} else if q.more == nil {
		rest := make([]section, 1, 2)
		rest[0] = current
		q.more = &rest
		e.pending[streamID] = q
	} else {
		*q.more = append(*q.more, current)
	}
	e.sections++
	encoded := current.required%(2*e.maxEntries) + 1
	if encoded < 255 && base >= current.required && base-current.required < 127 {
		lines[0], lines[1] = byte(encoded), byte(base-current.required)
		return lines, updates
	}
	prefix := appendInt(nil, 0, 8, encoded)
	if base >= current.required {
		prefix = appendInt(prefix, 0, 7, base-current.required)
	} else {
		prefix = appendInt(prefix, 0x80, 7, current.required-base-1)
	}
	return append(prefix, lines[2:]...), updates
}

func (t *dynamicTable) lookup(f HeaderField) (uint64, bool) {
	for i := len(t.entries) - 1; i >= 0; i-- {
		if t.entries[i] == f {
			return t.oldest() + uint64(i), true
		}
	}
	return 0, false
}

func (t *dynamicTable) canInsert(f HeaderField, evictBefore uint64) bool {
	if f.size() > t.capacity || t.inserted == maxInt {
		return false
	}
	size := t.size + f.size()
	for i, entry := range t.entries {
		if size <= t.capacity {
			break
		}
		if t.oldest()+uint64(i) >= evictBefore {
			return false
		}
		size -= entry.size()
	}
	return size <= t.capacity
}
