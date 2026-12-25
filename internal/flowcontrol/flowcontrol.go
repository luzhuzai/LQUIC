// Package flowcontrol contains QUIC stream and connection flow-control
// accounting. It deliberately does not know about packet or frame encoding.
package flowcontrol

import (
	"errors"
	"math"
	"sync"
)

var (
	ErrFlowControl = errors.New("QUIC flow control limit exceeded")
	ErrFinalSize   = errors.New("inconsistent QUIC stream final size")
	ErrOffset      = errors.New("QUIC stream offset overflow")
)

// Receiver accounts bytes by each stream's highest received offset. The
// connection-level counter is the sum of those per-stream high-water marks,
// as required by QUIC; retransmitted or overlapping bytes are not counted
// twice.
type Receiver struct {
	mu            sync.Mutex
	maxData       uint64
	maxStreamData uint64
	used          uint64
	consumed      uint64
	streams       map[uint64]receiveState
	inlineID      uint64
	previousID    uint64
	inline        receiveState
}

type receiveState struct {
	highest  uint64
	consumed uint64
	limit    uint64 // Zero inherits the current default. An override can only increase from it.
	final    bool
}

func NewReceiver(maxData, maxStreamData uint64) *Receiver {
	return &Receiver{maxData: maxData, maxStreamData: maxStreamData}
}

// OnData records a received half-open byte range [offset, offset+length).
// It is safe to call for retransmitted or overlapping STREAM data.
func (r *Receiver) OnData(streamID, offset, length uint64) error {
	end, ok := add(offset, length)
	if !ok {
		return ErrOffset
	}
	return r.update(streamID, end, false, true, nil)
}

// OnFinalSize reserves any not-yet-accounted portion of a stream final size.
// Repeating the same final size is permitted; changing it or choosing a size
// below already received data is a protocol error.
func (r *Receiver) OnFinalSize(streamID, finalSize uint64) error {
	return r.update(streamID, finalSize, true, true, nil)
}

// CheckData validates connection and stream limits before allocating
// reassembly buffers. The committing methods repeat checks under the lock.
func (r *Receiver) CheckData(streamID, end uint64, final bool) error {
	return r.update(streamID, end, final, false, nil)
}

// AdmitData validates the exclusive stream end before reserving buffer
// space. Once reserve succeeds, credit and any final size are committed
// before unlocking. The callback must not block or re-enter the receiver.
func (r *Receiver) AdmitData(streamID, end uint64, final bool, reserve func() error) error {
	return r.update(streamID, end, final, true, reserve)
}

func (r *Receiver) update(streamID, end uint64, final, commit bool, reserve func() error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.stateLocked(streamID)
	if state.final && (end > state.highest || final && end != state.highest) || final && end < state.highest {
		return ErrFinalSize
	}
	if end > state.maximum(r.maxStreamData) {
		return ErrFlowControl
	}
	newHighest := max(end, state.highest)
	delta := newHighest - state.highest
	if delta > r.maxData-r.used {
		return ErrFlowControl
	}
	if reserve != nil {
		if err := reserve(); err != nil {
			return err
		}
	}
	if !commit || delta == 0 && (!final || state.final) {
		return nil
	}
	r.used += delta
	state.highest = newHighest
	if final {
		state.final = true
	}
	r.storeLocked(streamID, state, true)
	return nil
}

// Extend advertises a larger connection or per-stream receive limit. Limits
// are absolute offsets and therefore may only increase.
func (r *Receiver) Extend(maxData, maxStreamData uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if maxData > r.maxData {
		r.maxData = maxData
	}
	if maxStreamData > r.maxStreamData {
		r.maxStreamData = maxStreamData
	}
}

// ExtendStream raises one stream's receive limit. A stream-specific limit
// overrides the initial default and cannot be lowered.
func (r *Receiver) ExtendStream(streamID, limit uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	state := r.stateLocked(streamID)
	if limit > state.maximum(r.maxStreamData) {
		state.limit = limit
		r.storeLocked(streamID, state, false)
	}
}

func (s receiveState) maximum(initial uint64) uint64 {
	if s.limit > 0 {
		return s.limit
	}
	return initial
}

// An active stream can be served entirely from the receiver. Its map
// entry, if any, only catches up when the inline slot changes owners.
// All access, including forgetting a stream, holds the receiver lock.
func (r *Receiver) stateLocked(id uint64) receiveState {
	if id == r.inlineID {
		return r.inline
	}
	return r.streams[id]
}

// On interleaved traffic, switching owners for every frame would just
// replace one map write with another. Require two successive admissions
// on the same stream before evicting a populated slot. Reads and credit
// updates can use the slot but do not influence that decision.
func (r *Receiver) storeLocked(id uint64, state receiveState, admitted bool) {
	promote := admitted && id == r.previousID
	if admitted {
		r.previousID = id
	}
	if id != r.inlineID && r.inline != (receiveState{}) {
		if r.streams == nil {
			r.streams = make(map[uint64]receiveState)
		}
		if !promote {
			r.streams[id] = state
			return
		}
		r.streams[r.inlineID] = r.inline
	}
	r.inlineID, r.inline = id, state
}

func (r *Receiver) Limits() (maxData, maxStreamData, used uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.maxData, r.maxStreamData, r.used
}

// StreamLimit returns the current absolute receive limit for streamID.
func (r *Receiver) StreamLimit(streamID uint64) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stateLocked(streamID).maximum(r.maxStreamData)
}

// StreamUsed returns the highest accounted receive offset for streamID.
func (r *Receiver) StreamUsed(streamID uint64) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stateLocked(streamID).highest
}

// Consume advances delivered or explicitly discarded credit. Unlike the
// received high-water mark, this count never advances for unread gaps.
func (r *Receiver) Consume(id, count uint64) (connectionRemaining, streamRemaining uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.stateLocked(id)
	if count <= st.consumed || count > st.highest {
		return r.maxData - r.consumed, st.maximum(r.maxStreamData) - st.consumed
	}
	r.consumed += count - st.consumed
	st.consumed = count
	r.storeLocked(id, st, false)
	return r.maxData - r.consumed, st.maximum(r.maxStreamData) - count
}

func (r *Receiver) Consumed() uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.consumed
}

// ForgetStream releases terminal per-stream accounting. Both the total
// received and consumed offsets remain cumulative for the connection.
func (r *Receiver) ForgetStream(id uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.streams, id)
	if id == r.inlineID {
		r.inline = receiveState{}
	}
	if id == r.previousID {
		r.previousID = r.inlineID
	}
}

// Sender accounts monotonically increasing stream offsets against peer
// MAX_DATA and MAX_STREAM_DATA values. Retransmission does not call OnSend;
// only newly written offset space consumes flow-control credit.
type Sender struct {
	reportedData    uint64
	reportedStreams map[uint64]uint64
	mu              sync.Mutex
	maxData         uint64
	maxStreamData   uint64
	used            uint64
	streams         map[uint64]uint64
	streamLimits    map[uint64]uint64
}

func NewSender(maxData, maxStreamData uint64) *Sender {
	return &Sender{maxData: maxData, maxStreamData: maxStreamData, streams: make(map[uint64]uint64), streamLimits: make(map[uint64]uint64)}
}

// OnSend advances a stream's highest sent offset. A rejected advance leaves
// all accounting unchanged.
func (s *Sender) OnSend(streamID, endOffset uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.streams[streamID]
	if endOffset <= old {
		return nil
	}
	if endOffset > s.streamLimitLocked(streamID) {
		return ErrFlowControl
	}
	delta := endOffset - old
	if delta > s.maxData-s.used {
		return ErrFlowControl
	}
	s.used += delta
	s.streams[streamID] = endOffset
	return nil
}

// UpdateMaxData and UpdateMaxStreamData apply peer flow-control updates.
// QUIC limits are monotonic; stale or duplicate updates are ignored.
func (s *Sender) UpdateMaxData(limit uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit > s.maxData {
		s.maxData = limit
	}
}

func (s *Sender) UpdateMaxStreamData(limit uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit > s.maxStreamData {
		s.maxStreamData = limit
	}
}

// UpdateStreamLimit applies a peer MAX_STREAM_DATA update for one stream.
func (s *Sender) UpdateStreamLimit(streamID, limit uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit > s.streamLimitLocked(streamID) {
		s.streamLimits[streamID] = limit
	}
}

// ForgetStream discards per-stream send offsets and limits after the stream is
// terminal. Connection-level bytes used are cumulative and remain accounted;
// QUIC stream IDs are never reused within a connection.
func (s *Sender) ForgetStream(streamID uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.streams, streamID)
	delete(s.streamLimits, streamID)
	delete(s.reportedStreams, streamID)
}

// Reserve advances both send offsets in one transaction. It is only
// for new, sequential data. OnSend still accepts retransmitted offsets.
func (s *Sender) Reserve(id, offset, length uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[id] != offset {
		return 0, ErrOffset
	}
	n := min(length, s.streamLimitLocked(id)-offset, s.maxData-s.used)
	if n > 0 {
		s.used += n
		s.streams[id] = offset + n
	}
	return n, nil
}

func (s *Sender) Available(streamID uint64) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	streamLeft := s.streamLimitLocked(streamID) - s.streams[streamID]
	connLeft := s.maxData - s.used
	if connLeft < streamLeft {
		return connLeft
	}
	return streamLeft
}

func (s *Sender) streamLimitLocked(streamID uint64) uint64 {
	if limit, ok := s.streamLimits[streamID]; ok {
		return limit
	}
	return s.maxStreamData
}

func (s *Sender) Limits() (maxData, maxStreamData, used uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.maxData, s.maxStreamData, s.used
}

func add(a, b uint64) (uint64, bool) {
	if math.MaxUint64-a < b {
		return 0, false
	}
	return a + b, true
}

// NewlyBlocked reports each exhausted limit only once, including a zero
// initial allowance. Unacknowledged notifications use normal loss recovery.
func (s *Sender) NewlyBlocked(id uint64) (conn, stream uint64, reportConn, reportStream bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	conn, stream = s.maxData, s.streamLimitLocked(id)
	if s.used == conn && s.reportedData != conn+1 {
		s.reportedData = conn + 1
		reportConn = true
	}
	if s.streams[id] == stream && s.reportedStreams[id] != stream+1 {
		if s.reportedStreams == nil {
			s.reportedStreams = make(map[uint64]uint64)
		}
		s.reportedStreams[id] = stream + 1
		reportStream = true
	}
	return
}

func (s *Sender) StreamLimit(id uint64) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streamLimitLocked(id)
}
