// Package streams implements QUIC stream byte-stream state independently of
// packet encoding and transport scheduling.
package streams

import (
	"errors"
	"io"
	"math"
	"sync"
	"sync/atomic"
	"time"

	"github.com/luzhuzai/LQUIC/internal/flowcontrol"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

var (
	ErrWouldBlock     = errors.New("QUIC stream would block")
	ErrStreamClosed   = errors.New("QUIC stream direction is closed")
	ErrStreamReset    = errors.New("QUIC stream was reset")
	ErrStopped        = errors.New("QUIC stream sending was stopped")
	ErrStreamExists   = errors.New("QUIC stream already exists")
	ErrBufferLimit    = errors.New("QUIC stream receive buffer limit exceeded")
	ErrDataConflict   = errors.New("overlapping QUIC STREAM data differs")
	ErrFinalSize      = errors.New("inconsistent QUIC stream final size")
	ErrOffsetOverflow = errors.New("QUIC stream offset overflow")
)

type Config struct {
	// ReceiveMaxData and ReceiveMaxStreamData are advertised absolute limits.
	ReceiveMaxData       uint64
	ReceiveMaxStreamData uint64
	// SendMaxData and SendMaxStreamData are the peer's current limits.
	SendMaxData       uint64
	SendMaxStreamData uint64
	// Buffer caps bound unique, not yet consumed receive bytes.
	MaxBufferedBytes       uint64
	MaxStreamBufferedBytes uint64
}

type Manager struct {
	mu       sync.Mutex
	config   Config
	receiver *flowcontrol.Receiver
	sender   *flowcontrol.Sender
	streams  map[uint64]*Stream
	buffered atomic.Uint64
}

func NewManager(cfg Config) *Manager {
	if cfg.MaxBufferedBytes == 0 {
		cfg.MaxBufferedBytes = cfg.ReceiveMaxData
	}
	if cfg.MaxStreamBufferedBytes == 0 {
		cfg.MaxStreamBufferedBytes = cfg.ReceiveMaxStreamData
	}
	return &Manager{
		config:   cfg,
		receiver: flowcontrol.NewReceiver(cfg.ReceiveMaxData, cfg.ReceiveMaxStreamData),
		sender:   flowcontrol.NewSender(cfg.SendMaxData, cfg.SendMaxStreamData),
		streams:  make(map[uint64]*Stream),
	}
}

// Open registers a QUIC stream ID. The transport must validate stream-ID
// initiator, direction, and peer stream-count limits before calling this.
func (m *Manager) Open(id uint64, canRead, canWrite bool) (*Stream, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.streams[id]; ok {
		return nil, ErrStreamExists
	}
	s := &Stream{manager: m, id: id, canRead: canRead, canWrite: canWrite}
	if !canRead {
		s.endReadLocked()
	}
	m.streams[id] = s
	return s, nil
}

func (m *Manager) Get(id uint64) (*Stream, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[id]
	return s, ok
}

// FinalState contains the receive metadata retained for late frames.
type FinalState struct {
	FinalSize uint64
	ResetCode uint64
	Reset     bool
}

// RemoveComplete drops the stream after both directions reach their
// terminal state. Connection-level credit remains cumulative.
func (m *Manager) RemoveComplete(id uint64, expected *Stream) bool {
	_, removed := RetireComplete(m, id, expected)
	return removed
}

// RetireComplete snapshots completion and the final receive state together.
// Never hold the stream lock while taking the manager lock.
func RetireComplete(m *Manager, id uint64, expected *Stream) (FinalState, bool) {
	if expected == nil {
		return FinalState{}, false
	}
	state, done := expected.completion()
	if !done {
		return FinalState{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.streams[id] != expected {
		return FinalState{}, false
	}
	delete(m.streams, id)
	m.sender.ForgetStream(id)
	return state, true
}

// UpdateSendLimits applies peer MAX_DATA and MAX_STREAM_DATA values.
func (m *Manager) UpdateSendLimits(maxData, maxStreamData uint64) {
	m.sender.UpdateMaxData(maxData)
	m.sender.UpdateMaxStreamData(maxStreamData)
}

// UpdateSendStreamLimit applies a peer MAX_STREAM_DATA update for one stream.
func (m *Manager) UpdateSendStreamLimit(streamID, maxStreamData uint64) {
	m.sender.UpdateStreamLimit(streamID, maxStreamData)
}

// ExtendReceiveLimits advertises larger local receive limits. The transport
// is responsible for emitting corresponding MAX_DATA/MAX_STREAM_DATA frames.
func (m *Manager) ExtendReceiveLimits(maxData, maxStreamData uint64) {
	m.receiver.Extend(maxData, maxStreamData)
}

// ExtendReceiveStreamLimit raises the receive limit for one stream.
func (m *Manager) ExtendReceiveStreamLimit(streamID, maxStreamData uint64) {
	m.receiver.ExtendStream(streamID, maxStreamData)
}

func (m *Manager) ReceiveUsage() (limit, streamLimit, used uint64) {
	return m.receiver.Limits()
}

func (m *Manager) ReceiveStreamLimit(streamID uint64) uint64 {
	return m.receiver.StreamLimit(streamID)
}

func (m *Manager) ReceiveStreamUsed(streamID uint64) uint64 {
	return m.receiver.StreamUsed(streamID)
}

func (m *Manager) SendUsage() (limit, streamLimit, used uint64) {
	return m.sender.Limits()
}

// Application reads return buffer capacity independently of the stream
// table. Reservations from concurrent receivers must still honor the cap.
func (m *Manager) BufferedBytes() uint64 { return m.buffered.Load() }

func (m *Manager) reserveBuffer(n uint64) bool {
	for {
		used := m.buffered.Load()
		if n > m.config.MaxBufferedBytes-used {
			return false
		}
		if m.buffered.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

func (m *Manager) releaseBuffer(n uint64) {
	if n != 0 {
		m.buffered.Add(-n)
	}
}

type Stream struct {
	mu                sync.Mutex
	manager           *Manager
	id                uint64
	callbacks         *abortCallback
	deadlines         *streamDeadlines
	buffer            reassembly
	tail              *receivePage
	readOffset        uint64
	receivedUnique    uint64
	receiveObserver   func(uint64, bool)
	finalSize         uint64
	resetCode         *uint64
	reliableSize      uint64
	writeAborted      chan struct{}
	delivery          sendDelivery
	readable          chan struct{}
	readDone          chan struct{}
	readAborted       chan struct{}
	stopCode          *uint64
	sendOffset        uint64
	sending           []wire.StreamFrame
	readEnded         atomic.Bool
	earlyData         bool
	canRead, canWrite bool
	hasFinalSize      bool
	readCanceled      bool
	sendClosed        bool
}

func (s *Stream) ID() uint64 { return s.id }

// Receive inserts bytes from a STREAM frame. Out-of-order data is retained
// until gaps are filled. Duplicate bytes are ignored and overlapping bytes
// must match. Set fin to declare final size at offset+len(data).
func (s *Stream) Receive(offset uint64, data []byte, fin bool) error {
	return s.ReceivePacket(offset, data, fin, nil, 0)
}

// ReceivePacket may take exclusive ownership of scratch when data is its
// sole payload. The caller must reuse *scratch for the next
// packet and must not read the former payload after this call.
func (s *Stream) ReceivePacket(offset uint64, data []byte, fin bool, scratch *[]byte, start int) error {
	end, ok := checkedAdd(offset, uint64(len(data)))
	if !ok {
		return ErrOffsetOverflow
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canRead {
		return ErrStreamClosed
	}
	if s.hasFinalSize && end > s.finalSize {
		return ErrFinalSize
	}
	if fin && s.hasFinalSize && s.finalSize != end {
		return ErrFinalSize
	}
	if fin && end < s.readOffset {
		return ErrFinalSize
	}
	if s.resetCode != nil {
		// Final size has already been reserved. Data beyond the smallest
		// reliable prefix can be discarded, even if its FIN arrives later.
		if offset >= s.reliableSize || s.readCanceled {
			return nil
		}
		if end > s.reliableSize {
			data = data[:s.reliableSize-offset]
			fin = false
		}
	}

	// A FIN already reserves the full advertised end offset. Finishing
	// the stream and charging its flow control is one atomic operation.
	record := func() error {
		if fin {
			if err := s.manager.receiver.OnFinalSize(s.id, end); err != nil {
				return err
			}
			s.finalSize, s.hasFinalSize = end, true
			return nil
		}
		return s.manager.receiver.OnData(s.id, offset, uint64(len(data)))
	}
	if s.readCanceled {
		if err := record(); err != nil {
			return err
		}
		s.recordConsumedLocked()
		s.notifyReceiveLocked()
		return nil
	}
	// Exact in-order arrivals need no overlap check or reassembly work
	// before charging flow control. Check all other frames up front so
	// peer errors still precede conflicts and local buffer limits.
	// A drained index doesn't force later arrivals down the sparse path.
	unindexed := len(s.buffer) == 0
	ordered := unindexed && s.resetCode == nil && offset == s.readOffset+s.receivedUnique
	if !ordered {
		if err := s.manager.receiver.CheckData(s.id, end, fin); err != nil {
			return err
		}
	}
	if offset < s.readOffset {
		drop := min(uint64(len(data)), s.readOffset-offset)
		offset += drop
		data = data[drop:]
	}
	added := uint64(len(data))
	sequential := unindexed && offset == s.readOffset+s.receivedUnique
	if added != 0 && !sequential {
		if s.tail != nil {
			s.indexSequential()
		}
		var err error
		added, err = s.buffer.check(offset, data)
		if err != nil {
			return err
		}
	}
	reserve := func() error {
		if s.receivedUnique+added > s.manager.config.MaxStreamBufferedBytes {
			return ErrBufferLimit
		}
		if added > 0 && !s.manager.reserveBuffer(added) {
			return ErrBufferLimit
		}
		return nil
	}
	if ordered {
		if err := s.manager.receiver.AdmitData(s.id, end, fin, reserve); err != nil {
			return err
		}
		if fin {
			s.finalSize, s.hasFinalSize = end, true
		}
	} else {
		if err := reserve(); err != nil {
			return err
		}
		if err := record(); err != nil {
			s.manager.releaseBuffer(added)
			return err
		}
	}
	if added > 0 {
		if sequential {
			if !ordered || scratch == nil || !s.takePacket(data, scratch, start) {
				s.appendSequential(data)
			}
		} else {
			if s.buffer == nil {
				s.buffer = smallReassemblies.Get().(reassembly)
			}
			s.buffer.put(offset, data)
		}
		s.receivedUnique += added
		if offset <= s.readOffset {
			s.signalReadable()
		}
	}
	s.notifyReceiveLocked()
	if s.hasFinalSize && s.finalSize == s.readOffset {
		s.endReadLocked()
	}
	return nil
}

// Readable signals new data, a changed read deadline or terminal state.
// Fetch it again before each wait, as a deadline change wakes all readers.
func (s *Stream) Readable() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readableLocked()
}

// A stream can be drained without waiting. The initial notification must
// still cover data received between a would-block read and registration.
func (s *Stream) readableLocked() <-chan struct{} {
	if s.readEnded.Load() {
		return s.readDoneLocked()
	}
	if s.readable == nil {
		s.readable = make(chan struct{}, 1)
		s.signalReadable()
	}
	return s.readable
}

func (s *Stream) signalReadable() {
	if s.readable == nil || s.receivedUnique == 0 {
		return
	}
	// Sequential arrivals are readable without consulting the sparse index.
	if s.tail == nil && !s.buffer[s.readOffset/blockSize].has(int(s.readOffset%blockSize)) {
		return
	}
	select {
	case s.readable <- struct{}{}:
	default:
	}
}

// Read consumes the next contiguous bytes. It returns ErrWouldBlock when no
// bytes are currently available and io.EOF after the final size is consumed.
func (s *Stream) Read(p []byte) (int, error) {
	n, err, _ := s.ReadWithCredit(p, 0, 0)
	return n, err
}

// ReadWithCredit reports whether the transport needs to advance limits
// or reap a completed stream, without taking the connection lock per byte.
func (s *Stream) ReadWithCredit(p []byte, connWindow, streamWindow uint64) (int, error, bool) {
	return ReadOrWait(s, p, nil, connWindow, streamWindow, nil)
}

// ReadWaitState carries the requested read mode. Ready and Deadline are
// valid only when ReadOrWait returns ErrWouldBlock.
type ReadWaitState struct {
	// VarInt limits a read to the first encoded integer. After a partial
	// delivery the reader must use ordinary reads for the remaining bytes.
	VarInt bool
	// Credit indicates a window update may be needed after a successful read.
	Credit   bool
	Ready    <-chan struct{}
	Deadline time.Time
}

// ReadOrWait consumes a contiguous prefix or installs the destination and
// wake channel before releasing the stream lock. Keeping offered separate
// from p lets ordinary small reads use stack storage. If offered is non-nil
// it must be p, and the caller must withdraw it on any error while waiting.
func ReadOrWait(s *Stream, p, offered []byte, connWindow, streamWindow uint64, wait *ReadWaitState) (int, error, bool) {
	if len(p) == 0 {
		return 0, nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canRead {
		return 0, ErrStreamClosed, false
	}
	if s.resetCode != nil && s.readOffset >= s.reliableSize || s.readCanceled {
		return 0, ErrStreamReset, true
	}
	if s.deadlines != nil {
		if err := deadlineError(s.deadlines.read); err != nil {
			return 0, err, false
		}
	}
	// Inspect only an initialized byte under the same lock that consumes it.
	// Sparse arrivals and empty borrowed destinations use the one-byte path.
	if wait != nil && wait.VarInt {
		width := 1
		if s.tail != nil {
			if head := s.tail.next; head.lo < head.hi {
				width = 1 << (head.data[head.lo] >> 6)
			}
		}
		p = p[:min(width, len(p))]
	}
	var n int
	if len(s.buffer) != 0 {
		n = s.buffer.read(s.readOffset, p)
	} else {
		n = s.readSequential(p)
		// Keep an empty index through the next receive batch. If another
		// gap opens before this read, indexSequential can reuse it.
		if n != 0 && s.buffer != nil && !s.hasFinalSize {
			s.buffer = nil
		}
	}
	if n == 0 {
		if s.hasFinalSize && s.readOffset == s.finalSize {
			return 0, io.EOF, false
		}
		if wait != nil {
			if wait.VarInt {
				offered = nil
			}
			wait.Ready, wait.Deadline = s.waitIntoLocked(offered, true)
		}
		return 0, ErrWouldBlock, false
	}
	s.readOffset += uint64(n)
	connLeft, streamLeft := s.recordConsumedLocked()
	if s.resetCode != nil && s.readOffset >= s.reliableSize {
		s.abortReadLocked()
	} else if s.hasFinalSize && s.readOffset == s.finalSize {
		s.endReadLocked()
	}
	s.receivedUnique -= uint64(n)
	if s.receivedUnique != 0 {
		s.signalReadable()
	}
	s.manager.releaseBuffer(uint64(n))
	if s.receivedUnique == 0 && s.hasFinalSize {
		if s.finalSize <= 8*blockSize && len(s.buffer) == 0 && s.buffer != nil {
			smallReassemblies.Put(s.buffer)
		}
		s.buffer = nil
	}
	credit := connLeft <= connWindow/2 || !s.hasFinalSize && streamLeft <= streamWindow/2
	if wait != nil {
		wait.Credit = credit
	}
	return n, nil, credit || s.readEnded.Load() && (!s.canWrite || s.sendClosed && s.delivery.complete(s.sendOffset))
}

// Reset is a peer reset with no reliable prefix.
func (s *Stream) Reset(finalSize, applicationCode uint64) error {
	return s.ResetAt(finalSize, applicationCode, 0)
}

func (s *Stream) discardBufferedLocked() {
	for s.tail != nil {
		s.dropHead()
	}
	for _, b := range s.buffer {
		b.release()
	}
	s.buffer = nil
	s.manager.releaseBuffer(s.receivedUnique)
	s.receivedUnique = 0
}

// StopSending records a peer request to stop the local sending direction.
// The caller should emit a matching RESET_STREAM if data has been sent.
func (s *Stream) StopSending(applicationCode uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canWrite {
		return ErrStreamClosed
	}
	if s.sendClosed && s.delivery.complete(s.sendOffset) {
		return nil
	}
	if s.stopCode == nil {
		v := applicationCode
		s.stopCode = &v
		s.abortWriteLocked()
	}
	return nil
}

// Complete reports whether every direction supported by this stream is
// terminal. Reliable bytes must be delivered in both directions, including
// any remaining prefix after a RESET_STREAM_AT.
func (s *Stream) Complete() bool {
	_, done := s.completion()
	return done
}

func (s *Stream) completion() (FinalState, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	readDone := !s.canRead || (s.hasFinalSize && (s.readCanceled || s.readOffset == s.finalSize || (s.resetCode != nil && s.readOffset >= s.reliableSize)))
	writeDone := !s.canWrite || s.sendClosed && s.delivery.complete(s.sendOffset)
	if !readDone || !writeDone {
		return FinalState{}, false
	}
	state := FinalState{FinalSize: s.finalSize}
	if s.resetCode != nil {
		state.Reset, state.ResetCode = true, *s.resetCode
	}
	return state, true
}

// Write reserves peer flow-control credit and returns the accepted offset and
// byte count. The returned bytes are newly written stream data; retransmission
// and packetization remain the transport's responsibility.
func (s *Stream) Write(p []byte) (offset uint64, n int, err error) {
	return s.WriteWithFIN(p, false)
}

// WriteWithFIN closes the send half only when the entire slice fits.
// A zero-length FIN does not require flow-control credit.
func (s *Stream) WriteWithFIN(p []byte, fin bool) (offset uint64, n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkWriteLocked(len(p)); err != nil {
		return s.sendOffset, 0, err
	}
	return s.reserveWriteLocked(len(p), fin)
}

func (s *Stream) checkWriteLocked(length int) error {
	if s.stopCode != nil {
		return ErrStopped
	}
	if !s.canWrite || s.sendClosed {
		return ErrStreamClosed
	}
	if length > 0 && s.deadlines != nil {
		return deadlineError(s.deadlines.write)
	}
	return nil
}

func (s *Stream) reserveWriteLocked(length int, fin bool) (offset uint64, n int, err error) {
	offset = s.sendOffset
	if length > 0 {
		accepted, e := s.manager.sender.Reserve(s.id, offset, uint64(length))
		if e != nil {
			return offset, 0, e
		}
		if accepted == 0 {
			return offset, 0, ErrWouldBlock
		}
		n = int(accepted)
		s.sendOffset += accepted
	}
	s.sendClosed = fin && n == length
	return offset, n, nil
}

// CloseWrite returns the final send offset and marks the sending half closed.
func (s *Stream) CloseWrite() (finalSize uint64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.canWrite {
		return s.sendOffset, ErrStreamClosed
	}
	s.sendClosed = true
	return s.sendOffset, nil
}

func (s *Stream) SendOffset() uint64    { s.mu.Lock(); defer s.mu.Unlock(); return s.sendOffset }
func (s *Stream) ReceiveOffset() uint64 { s.mu.Lock(); defer s.mu.Unlock(); return s.readOffset }

func (s *Stream) ResetCode() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.resetCode == nil {
		return 0, false
	}
	return *s.resetCode, true
}

func (s *Stream) StopCode() (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopCode == nil {
		return 0, false
	}
	return *s.stopCode, true
}

func checkedAdd(a, b uint64) (uint64, bool) {
	if math.MaxUint64-a < b {
		return 0, false
	}
	return a + b, true
}

// ReadEnded lets the transport check for terminal reads without allocating
// a notification channel or acquiring the stream lock for every frame.
func (s *Stream) ReadEnded() bool { return s.readEnded.Load() }

// ReadEOF reports a consumed FIN, excluding resets and shutdown. A
// one-time check should not create a channel just to inspect its state.
func (s *Stream) ReadEOF() bool {
	if !s.readEnded.Load() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.readAborted:
		return false
	default:
		return s.hasFinalSize && s.readOffset == s.finalSize && s.resetCode == nil
	}
}

// ReadDone is closed as soon as no more bytes can be read.
func (s *Stream) ReadDone() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.readDoneLocked()
}

func (s *Stream) readDoneLocked() <-chan struct{} {
	if s.readDone == nil {
		s.readDone = make(chan struct{})
		if s.readEnded.Load() {
			close(s.readDone)
		}
	}
	return s.readDone
}

func (s *Stream) endReadLocked() {
	if !s.readEnded.Load() {
		s.readEnded.Store(true)
		// Readers only need a single wake channel. A separate ReadDone
		// subscription stays lazy for callers interested solely in EOF.
		if s.readable != nil {
			close(s.readable)
			s.readable = nil
		}
		if s.readDone != nil {
			close(s.readDone)
		}
	}
}

// CancelRead frees buffered bytes immediately. Later STREAM and RESET_STREAM
// frames still participate in connection flow control and final-size checks.
func (s *Stream) CancelRead() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readEnded.Load() {
		return false
	}
	needStop := !s.hasFinalSize || s.receivedUnique < s.finalSize-s.readOffset
	s.readCanceled = true
	s.recordConsumedLocked()
	s.discardBufferedLocked()
	s.abortReadLocked()
	return needStop
}

// AbortReads interrupts blocked readers when the connection closes.
func (m *Manager) AbortReads() {
	m.mu.Lock()
	live := make([]*Stream, 0, len(m.streams))
	for _, s := range m.streams {
		live = append(live, s)
	}
	m.mu.Unlock()
	for _, s := range live {
		s.mu.Lock()
		s.abortReadLocked()
		s.abortWriteLocked()
		s.mu.Unlock()
	}
}

func (s *Stream) ReadAborted() <-chan struct{} { return ReadAbortSignal(s, true) }

// ReadAbortSignal returns the current signal without allocating one for a
// poll. abortReadLocked installs a closed channel even without a subscriber.
func ReadAbortSignal(s *Stream, subscribe bool) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if subscribe && s.readAborted == nil {
		s.readAborted = make(chan struct{})
	}
	return s.readAborted
}
func (s *Stream) abortReadLocked() {
	if s.readAborted == nil {
		s.readAborted = make(chan struct{})
	}
	select {
	case <-s.readAborted:
	default:
		close(s.readAborted)
		s.notifyAbortLocked()
	}
	s.endReadLocked()
}

// MarkEarlyData stores replay context on the object retained by an
// application, even after the transport reclaims the stream ID.
func (s *Stream) MarkEarlyData()     { s.mu.Lock(); s.earlyData = true; s.mu.Unlock() }
func (s *Stream) WasEarlyData() bool { s.mu.Lock(); defer s.mu.Unlock(); return s.earlyData }

func (m *Manager) NewlyBlocked(id uint64) (uint64, uint64, bool, bool) {
	return m.sender.NewlyBlocked(id)
}
func (m *Manager) SendStreamLimit(id uint64) uint64 { return m.sender.StreamLimit(id) }
