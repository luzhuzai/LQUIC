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
	byType [4][]retiredStreamRange
	recent []closedStream
	cursor int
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
	if len(r.recent) < maxClosedStreams {
		if len(r.recent) == cap(r.recent) && len(r.recent) >= 512 {
			// Avoid a backing array larger than the fixed replay window.
			v := make([]closedStream, len(r.recent), maxClosedStreams)
			copy(v, r.recent)
			r.recent = v
		}
		r.recent = append(r.recent, closedStream{id, final})
		return 0, false
	}
	old := r.recent[r.cursor].id
	r.recent[r.cursor] = closedStream{id, final}
	r.cursor = (r.cursor + 1) % maxClosedStreams
	return old, true
}

// Only consult the bounded FIFO after the interval index confirms a
// replay. In-order traffic never searches the FIFO. Search newest first.
func (r *retiredStreams) finalSize(id uint64) (uint64, bool) {
	for i := r.cursor - 1; i >= 0; i-- {
		if r.recent[i].id == id {
			return r.recent[i].final, true
		}
	}
	for i := len(r.recent) - 1; i >= r.cursor; i-- {
		if r.recent[i].id == id {
			return r.recent[i].final, true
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
