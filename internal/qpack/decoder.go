package qpack

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	MaxFieldSectionSize = 1 << 20
	MaxTableCapacity    = 4096
	MaxBlockedStreams   = 16
)

// A Decoder belongs to one connection. One goroutine consumes the peer's
// encoder stream while any number of request streams can decode concurrently.
type Decoder struct {
	mu                   sync.Mutex
	table                dynamicTable
	capacity, maxBlocked uint64
	blocked              map[uint64]uint64
	active               map[uint64]chan struct{}
	fieldLimit           uint64
	blockedTimeout       time.Duration
	changed              chan struct{}
	closed               bool
	instructionBuf       [10]byte
	feedback             io.Writer
	feedbackMu           sync.Mutex
	reported             uint64 // decoder stream insert count, including implicit ACKs
}

// Close releases blocked sections, including sections whose QUIC stream
// already reached FIN and was removed from the stream manager.
func (d *Decoder) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.closed = true
		close(d.changed)
	}
}

func NewDecoder(capacity, blocked uint64, feedback io.Writer) *Decoder {
	return NewDecoderWithLimits(feedback, capacity, blocked, MaxFieldSectionSize, 0)
}

// NewDecoderWithLimits takes the exact limits advertised to the encoder.
// A positive timeout bounds each wait for missing dynamic table insertions.
func NewDecoderWithLimits(feedback io.Writer, capacity, blocked, fieldLimit uint64, timeout time.Duration) *Decoder {
	return &Decoder{
		capacity: capacity, maxBlocked: blocked, feedback: feedback,
		fieldLimit: min(fieldLimit, MaxFieldSectionSize), blockedTimeout: timeout,
		changed: make(chan struct{}), blocked: make(map[uint64]uint64), active: make(map[uint64]chan struct{}),
	}
}

// ConsumeEncoder processes unframed instructions until the critical stream
// closes or an instruction is invalid. The caller maps closure to HTTP/3.
func (d *Decoder) ConsumeEncoder(stream io.Reader) error {
	// Critical streams live for the entire connection. Large literals use io.ReadFull.
	r := bufio.NewReaderSize(stream, 256)
	for {
		b, err := r.ReadByte()
		if err != nil {
			return err
		}
		if d.capacity == 0 {
			return errCapacity
		}
		if err := d.instruction(r, b); err != nil {
			return err
		}
	}
}

func (d *Decoder) instruction(r reader, b byte) error {
	var f HeaderField
	var err error
	switch {
	case b&0x80 != 0:
		i, e := readInt(r, b, 6)
		if e != nil {
			return e
		}
		if b&0x40 != 0 {
			f, err = staticField(i)
		} else {
			f, err = d.relative(i)
		}
		if err == nil {
			f.Value, err = readValue(r, d.capacity)
		}
	case b&0x40 != 0:
		f.Name, err = readString(r, b, 5, d.capacity)
		if err == nil {
			f.Value, err = readValue(r, d.capacity)
		}
	case b&0x20 != 0:
		n, e := readInt(r, b, 5)
		if e != nil {
			return e
		}
		if n > d.capacity {
			return errCapacity
		}
		d.mu.Lock()
		d.table.resize(n)
		d.mu.Unlock()
		return nil
	default:
		i, e := readInt(r, b, 5)
		if e != nil {
			return e
		}
		f, err = d.relative(i)
	}
	if err != nil {
		return err
	}
	d.mu.Lock()
	err = d.table.insert(f)
	count := d.table.inserted
	if err == nil && !d.closed && len(d.blocked) != 0 {
		close(d.changed)
		d.changed = make(chan struct{})
	}
	d.mu.Unlock()
	if err != nil {
		return err
	}
	// Section ACKs can race insertions. Serialize the count update with
	// writing the instruction so the peer never counts one insert twice.
	d.feedbackMu.Lock()
	defer d.feedbackMu.Unlock()
	if count <= d.reported {
		return nil
	}
	err = d.writeFeedbackLocked(0, 6, count-d.reported)
	if err == nil {
		d.reported = count
	}
	return err
}

func (d *Decoder) relative(i uint64) (HeaderField, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.table.at(d.table.inserted - 1 - i)
}

var (
	ErrFeedback       = errors.New("qpack: decoder stream write failed")
	ErrBlockedTimeout = fmt.Errorf("%w: timed out waiting for dynamic entries", ErrCanceled)
	ErrTruncatedFrame = errors.New("qpack: premature FIN within field section frame")
)

// feedbackMu covers encoding and the entire synchronous write. A 62-bit
// instruction needs one prefix byte and at most nine continuation bytes.
func (d *Decoder) writeFeedbackLocked(pattern byte, bits uint, value uint64) error {
	data := appendInt(d.instructionBuf[:0], pattern, bits, value)
	if err := writeAll(d.feedback, data); err != nil {
		return fmt.Errorf("%w: %w", ErrFeedback, err)
	}
	return nil
}

// Cancel also releases a pending Decode even if the stream reached FIN and
// its transport-level cancellation signal can no longer fire.
func (d *Decoder) Cancel(streamID uint64) error {
	if d.capacity == 0 {
		return nil
	}
	d.mu.Lock()
	if abort := d.active[streamID]; abort != nil {
		close(abort)
		d.active[streamID] = nil
	}
	d.mu.Unlock()
	d.feedbackMu.Lock()
	defer d.feedbackMu.Unlock()
	return d.writeFeedbackLocked(0x40, 6, streamID)
}

// Decode processes a complete in-memory field section.
func (d *Decoder) Decode(streamID uint64, block []byte, canceled <-chan struct{}) ([]HeaderField, error) {
	return d.DecodeFrom(streamID, bytes.NewReader(block), uint64(len(block)), canceled)
}

// Read the prefix without any read-ahead to retain the blocked stream's
// QUIC flow-control credit (RFC 9204 §2.2). After unblocking, buffer only
// within this frame. No decoder lock is held while reading the transport.
type fieldReader struct {
	io.LimitedReader
	prefix [2]byte
	second bool
	fields *bufio.Reader
	abort  chan struct{}
}

// A reader is owned exclusively by a single DecodeFrom invocation. Reuse
// its scratch storage only after all references in the active map are gone.
var fieldReaders = sync.Pool{New: func() any { return new(fieldReader) }}

func (r *fieldReader) ReadByte() (byte, error) {
	if r.second {
		r.second = false
		return r.prefix[1], nil
	}
	_, err := io.ReadFull(&r.LimitedReader, r.prefix[:1])
	return r.prefix[0], err
}

func aborted(signal <-chan struct{}) bool {
	select {
	case <-signal:
		return true
	default:
		return false
	}
}

// DecodeFrom consumes exactly length bytes on success. Callers process
// field sections in wire order for each stream. On error, cancel the stream
// and send Cancel to release the peer's pending references.
func (d *Decoder) DecodeFrom(streamID uint64, src io.Reader, length uint64, canceled <-chan struct{}) ([]HeaderField, error) {
	return d.DecodeInto(nil, streamID, src, length, canceled)
}

// DecodeInto uses caller-owned scratch for the decoded section. The returned
// fields may alias scratch. The decoder never keeps that slice after return.
func (d *Decoder) DecodeInto(scratch []HeaderField, streamID uint64, src io.Reader, length uint64, canceled <-chan struct{}) ([]HeaderField, error) {
	return d.DecodeStreamInto(scratch, streamID, src, length, func(bool) <-chan struct{} { return canceled })
}

// DecodeStreamInto polls for cancellation before reading and before a
// Section Acknowledgment. Only a blocked section needs a live subscription.
// A poll must return a closed channel if cancellation already occurred.
func (d *Decoder) DecodeStreamInto(scratch []HeaderField, streamID uint64, src io.Reader, length uint64, signal func(subscribe bool) <-chan struct{}) (_ []HeaderField, err error) {
	// 30-bit Huffman codes can make a valid literal larger on the wire
	// than its uncompressed size. The extra allowance covers the prefix.
	if length > 4*d.fieldLimit+20 {
		return nil, ErrFieldSectionSize
	}
	r := fieldReaders.Get().(*fieldReader)
	r.R, r.N = src, int64(length)
	defer func() {
		r.R = nil
		if r.fields != nil {
			r.fields.Reset(nil)
		}
		fieldReaders.Put(r)
	}()
	defer func() {
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			if r.N > 0 {
				err = ErrTruncatedFrame
			} else {
				err = io.ErrUnexpectedEOF // malformed QPACK inside a complete frame
			}
		}
	}()
	if aborted(signal(false)) {
		return nil, ErrCanceled
	}
	// Every section prefix occupies at least two bytes. Fetch both in
	// one read, without consuming field lines before a possible wait.
	// The second byte can also continue a long Required Insert Count.
	if _, err = io.ReadFull(&r.LimitedReader, r.prefix[:]); err != nil {
		return nil, err
	}
	r.second = true
	encoded, err := readInt(r, r.prefix[0], 8)
	if err != nil {
		return nil, err
	}
	b, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	delta, err := readInt(r, b, 7)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	required, err := requiredInserts(encoded, d.table.inserted, d.capacity/32)
	if err != nil || d.closed {
		d.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, ErrCanceled
	}
	base := required + delta
	if b&0x80 != 0 {
		if required <= delta {
			d.mu.Unlock()
			return nil, errIndex
		}
		base = required - delta - 1
	}
	if base > maxInt || required != 0 && r.N == 0 {
		d.mu.Unlock()
		return nil, errIndex
	}
	var abort chan struct{}
	if required != 0 {
		if _, exists := d.active[streamID]; exists {
			d.mu.Unlock()
			return nil, errors.New("qpack: concurrent sections on one stream")
		}
		if r.abort == nil {
			r.abort = make(chan struct{})
		}
		abort = r.abort
		d.active[streamID] = abort
		defer func() {
			d.mu.Lock()
			// Cancel closes the channel and clears this entry. Never reuse
			// a closed signal, even on a different stream or connection.
			if d.active[streamID] == nil {
				r.abort = nil
			}
			delete(d.active, streamID)
			d.mu.Unlock()
		}()
		if required > d.table.inserted {
			err = d.waitLocked(streamID, required, abort, signal)
			if err != nil {
				d.mu.Unlock()
				return nil, err
			}
		}
	}
	d.mu.Unlock()
	// Do not prefetch beyond the prefix until the table is ready. Preserve
	// the existing buffer sizes for larger field sections.
	var reader *bufio.Reader
	if r.N <= 256 {
		if r.fields == nil {
			r.fields = bufio.NewReaderSize(nil, 256)
		}
		reader = r.fields
		reader.Reset(&r.LimitedReader)
	} else {
		reader = bufio.NewReaderSize(&r.LimitedReader, int(min(r.N, 4096)))
	}
	fields, err := d.decodeFields(scratch, reader, &r.LimitedReader, base, required)
	if err != nil {
		return nil, err
	}
	if required > 0 {
		d.feedbackMu.Lock()
		defer d.feedbackMu.Unlock()
		// Never emit a Section Ack after a concurrent Stream Cancellation.
		if aborted(abort) || aborted(signal(false)) {
			return nil, ErrCanceled
		}
		if err = d.writeFeedbackLocked(0x80, 7, streamID); err != nil {
			return nil, err
		}
		d.reported = max(d.reported, required)
	}
	return fields, nil
}

// waitLocked returns with d.mu held. Count only genuinely blocked streams;
// a goroutine signaled by an insertion might not have resumed yet.
func (d *Decoder) waitLocked(id, required uint64, abort <-chan struct{}, signal func(bool) <-chan struct{}) error {
	var waiting uint64
	for _, target := range d.blocked {
		if target > d.table.inserted {
			waiting++
		}
	}
	if waiting >= d.maxBlocked {
		return errors.New("qpack: too many blocked streams")
	}
	d.blocked[id] = required
	defer delete(d.blocked, id)
	var deadline <-chan time.Time
	if d.blockedTimeout > 0 {
		timer := time.NewTimer(d.blockedTimeout)
		defer timer.Stop()
		deadline = timer.C
	}
	var canceled <-chan struct{}
	for required > d.table.inserted {
		if d.closed {
			return ErrCanceled
		}
		changed := d.changed
		d.mu.Unlock()
		if canceled == nil {
			canceled = signal(true)
		}
		select {
		case <-changed:
			d.mu.Lock()
		case <-abort:
			d.mu.Lock()
			return ErrCanceled
		case <-canceled:
			d.mu.Lock()
			return ErrCanceled
		case <-deadline:
			d.mu.Lock()
			return ErrBlockedTimeout
		}
	}
	if d.closed || aborted(abort) || aborted(canceled) {
		return ErrCanceled
	}
	return nil
}

// RFC 9204 Section 4.5.1.1. The modulo range is derived from the advertised
// maximum table capacity, even when the current capacity is smaller.
func requiredInserts(encoded, inserted, maxEntries uint64) (uint64, error) {
	if encoded == 0 {
		return 0, nil
	}
	full := 2 * maxEntries
	if encoded > full {
		return 0, errIndex
	}
	upper := inserted + maxEntries
	required := upper - upper%full + encoded - 1
	if required > upper {
		if required <= full {
			return 0, errIndex
		}
		required -= full
	}
	if required == 0 || required > maxInt {
		return 0, errIndex
	}
	return required, nil
}

func (d *Decoder) decodeFields(scratch []HeaderField, r *bufio.Reader, src *io.LimitedReader, base, required uint64) ([]HeaderField, error) {
	fields := scratch[:0]
	if fields == nil {
		fields = make([]HeaderField, 0, min(8, src.N))
	}
	var size, highest uint64
	for src.N > 0 || r.Buffered() > 0 {
		b, err := r.ReadByte()
		if err != nil {
			return nil, err
		}
		var f HeaderField
		if d.fieldLimit-size < 32 {
			return nil, ErrFieldSectionSize
		}
		remaining := d.fieldLimit - size - 32
		literal := b&0x80 == 0 && b&0xf0 != 0x10
		if b&0xe0 == 0x20 { // literal field line with a literal name
			f.Name, err = readString(r, b, 3, remaining)
			f.NeverIndex = b&0x10 != 0
		} else {
			var bits uint
			var static, post, never bool
			switch {
			case b&0x80 != 0:
				bits, static = 6, b&0x40 != 0
			case b&0x40 != 0:
				bits, static, never = 4, b&0x10 != 0, b&0x20 != 0
			case b&0x10 != 0:
				bits, post = 4, true
			default:
				bits, post, never = 3, true, b&8 != 0
			}
			i, e := readInt(r, b, bits)
			if e != nil {
				return nil, e
			}
			if static {
				f, err = staticField(i)
			} else {
				abs := base - i - 1
				if post {
					abs = base + i
				}
				if abs >= required {
					return nil, errIndex
				}
				d.mu.Lock()
				f, err = d.table.at(abs)
				d.mu.Unlock()
				highest = max(highest, abs+1)
			}
			f.NeverIndex = never
		}
		if err != nil {
			return nil, err
		}
		if literal {
			if uint64(len(f.Name)) > remaining {
				return nil, ErrFieldSectionSize
			}
			f.Value, err = readValue(r, remaining-uint64(len(f.Name)))
			if err != nil {
				return nil, err
			}
		}
		size += f.size()
		if size > d.fieldLimit {
			return nil, ErrFieldSectionSize
		}
		fields = append(fields, f)
	}
	if highest != required {
		return nil, errIndex
	}
	return fields, nil
}
