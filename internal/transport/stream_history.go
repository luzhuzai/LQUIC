package transport

import (
	"sort"

	"github.com/luzhuzai/LQUIC/internal/streams"
)

const (
	// Preserve full final-size and reset-code validation for recent streams.
	// Older streams can be ignored but must never be implicitly reopened.
	maxClosedStreams = 1024
	// An application that stops calling Accept must eventually stop granting
	// stream credit. Allow a bounded number of early completions per connection.
	maxReapedIncoming = 256
)

type retiredStreamRange struct{ first, last uint64 }
type closedStream struct{ id, final uint64 }
type retiredStreams struct {
	byType            [4][]retiredStreamRange
	recent            []closedStream
	head, used, count int // first slot, occupied slots, and logical streams
}

func (r *retiredStreams) contains(id uint64) bool {
	a, n := r.byType[id&3], id>>2
	i := sort.Search(len(a), func(i int) bool { return a[i].last >= n })
	return i < len(a) && a[i].first <= n
}

// Retired IDs compress into intervals within each QUIC stream type. Gaps
// correspond to still-open or unobserved streams within the stream limit.
func (r *retiredStreams) add(id, final uint64) (uint64, bool) {
	a, n := r.byType[id&3], id>>2
	i := sort.Search(len(a), func(i int) bool { return a[i].last+1 >= n })
	if i == len(a) || a[i].first > n+1 {
		a = append(a, retiredStreamRange{})
		copy(a[i+1:], a[i:])
		a[i] = retiredStreamRange{n, n}
	} else {
		a[i].first = min(a[i].first, n)
		a[i].last = max(a[i].last, n)
		if i+1 < len(a) && a[i].last+1 >= a[i+1].first {
			a[i].last = a[i+1].last
			a = append(a[:i+1], a[i+2:]...)
		}
	}
	r.byType[id&3] = a
	return r.push(id, final)
}

// In the FIFO, a run of consecutive IDs of one stream type with identical
// final sizes takes two records, the first and last. QUIC stream IDs use
// only 62 bits, so the high bit distinguishes the start of a run. A single
// entry still stores the full final size. Mixed traffic costs no more slots
// than the uncompressed FIFO.
const runStart uint64 = 1 << 63

// The ring grows in powers of two and is never larger than maxClosedStreams.
func (r *retiredStreams) entry(i int) *closedStream {
	return &r.recent[(r.head+i)&(len(r.recent)-1)]
}

func (r *retiredStreams) pop() uint64 {
	first := r.entry(0)
	id := first.id &^ runStart
	if first.id&runStart != 0 && id+4 < r.entry(1).id {
		first.id += 4
	} else {
		// For a two-stream run the remaining endpoint is now a singleton.
		r.head = (r.head + 1) & (len(r.recent) - 1)
		r.used--
	}
	return id
}

func (r *retiredStreams) push(id, final uint64) (old uint64, evicted bool) {
	if r.count == maxClosedStreams {
		old, evicted = r.pop(), true
	} else {
		r.count++
	}
	if r.used > 0 {
		last := r.entry(r.used - 1)
		if last.id+4 == id && last.final == final {
			if r.used > 1 && r.entry(r.used-2).id&runStart != 0 {
				last.id = id
				return
			}
			last.id |= runStart
		}
	}
	if r.used == len(r.recent) {
		grown := make([]closedStream, max(1, 2*r.used))
		n := copy(grown, r.recent[r.head:])
		copy(grown[n:], r.recent[:r.head])
		r.recent, r.head = grown, 0
	}
	*r.entry(r.used) = closedStream{id, final}
	r.used++
	return
}

// Only consult the bounded FIFO after the interval index confirms a
// replay. In-order traffic never searches the FIFO. Search newest first.
func (r *retiredStreams) finalSize(id uint64) (uint64, bool) {
	for i := r.used - 1; i >= 0; i-- {
		s := r.entry(i)
		if s.id == id {
			return s.final, true
		}
		if s.id&runStart != 0 && id&3 == s.id&3 && id >= s.id&^runStart && id < r.entry(i+1).id {
			return s.final, true
		}
	}
	return 0, false
}

func (c *Connection) rememberStreamLocked(id uint64, st *streams.Stream) {
	// Both directions are terminal. Keep the final offset for late frames.
	// Connection flow-control totals remain cumulative.
	final, _ := st.ReceiveFinalSize()
	if old, evicted := c.retiredStreams.add(id, final); evicted {
		delete(c.resetCodes, old)
	}
	c.streamManager.ForgetReceiveStream(id)
	if code, ok := st.ResetCode(); ok {
		_ = c.recordResetCodeLocked(id, code)
	}
}

func (c *Connection) recordResetCodeLocked(id, code uint64) error {
	if c.resetCodes == nil {
		c.resetCodes = make(map[uint64]uint64)
	}
	if old, ok := c.resetCodes[id]; ok && old != code {
		return streams.ErrResetState
	}
	c.resetCodes[id] = code
	return nil
}

// A control frame may open a peer stream before its first STREAM frame.
// On local unidirectional streams only our send half exists.
func (c *Connection) getOrOpenControlStreamLocked(id uint64) (*streams.Stream, error) {
	if st, ok := c.streamManager.Get(id); ok {
		return st, nil
	}
	return c.getOrOpenPeerReceiveStreamLocked(id)
}
