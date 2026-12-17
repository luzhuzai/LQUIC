package moqt

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/luzhuzai/LQUIC/webtransport"
)

// Read a preamble on its own goroutine: a stalled subgroup must not prevent
// SETUP, a FETCH or another subgroup from making progress. WebTransport limits
// how many incoming streams can remain open concurrently.
func (s *WebTransportAdapter) acceptStreams(ctx context.Context) {
	for {
		stream, err := s.wt.AcceptUniStream(ctx)
		if err != nil {
			if ctx.Err() == nil {
				s.fail(err)
			}
			return
		}
		go s.dispatchStream(ctx, stream)
	}
}

func (s *WebTransportAdapter) dispatchStream(ctx context.Context, stream *webtransport.WebTransportStream) {
	stop := context.AfterFunc(ctx, func() { _ = stream.CancelRead(1) })
	defer stop()
	typ, err := readStreamVarint(stream)
	if err == nil {
		switch {
		case typ == StreamSetup:
			s.acceptControl(stream)
			return
		case typ == StreamPadding:
			err = readPadding(stream)
		case typ == StreamFetch:
			err = s.receiveFetch(stream)
		case typ < 128 && typ&StreamSubgroup != 0:
			var h SubgroupHeader
			h, err = readSubgroupHeader(stream, typ)
			if err == nil {
				reader := &SubgroupReader{Header: h, stream: stream, session: s, first: true, reader: bufio.NewReader(stream)}
				select {
				case s.subgroups <- reader:
					return
				case <-ctx.Done():
				}
			}
		default:
			err = fmt.Errorf("%w: unknown MOQT unidirectional stream type %#x", ErrProtocol, typ)
		}
	}
	_ = stream.Close()
	if err != nil && ctx.Err() == nil {
		if _, reset := stream.ResetCode(); !reset {
			s.fail(err)
		}
	}
}

func readPadding(r io.Reader) error {
	var b [4096]byte
	for {
		n, err := r.Read(b[:])
		for _, v := range b[:n] {
			if v != 0 {
				return fmt.Errorf("%w: nonzero stream padding", ErrProtocol)
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

func readSubgroupHeader(r io.Reader, flags uint64) (SubgroupHeader, error) {
	h := SubgroupHeader{Properties: flags&1 != 0, SubgroupIDMode: uint8(flags >> 1 & 3), EndOfGroup: flags&8 != 0, DefaultPriority: flags&0x20 != 0, FirstObject: flags&0x40 != 0}
	if h.SubgroupIDMode == 3 {
		return h, ErrProtocol
	}
	var err error
	if h.TrackAlias, err = readStreamVarint(r); err != nil {
		return h, err
	}
	if h.GroupID, err = readStreamVarint(r); err != nil {
		return h, err
	}
	if h.SubgroupIDMode == 2 {
		if h.SubgroupID, err = readStreamVarint(r); err != nil {
			return h, err
		}
	}
	h.Priority = 128
	if !h.DefaultPriority {
		var p [1]byte
		if _, err = io.ReadFull(r, p[:]); err != nil {
			return h, err
		}
		h.Priority = p[0]
	}
	return h, nil
}

// SubgroupReader yields objects in increasing Object ID order before FIN.
// For mode 1 the first read also resolves Header.SubgroupID. When the header's
// EndOfGroup flag is set, only a clean EOF establishes the final group object.
type SubgroupReader struct {
	Header          SubgroupHeader
	stream          *webtransport.WebTransportStream
	session         *WebTransportAdapter
	reader          *bufio.Reader
	first, terminal bool
	previous        uint64
}

func (s *WebTransportAdapter) AcceptSubgroup(ctx context.Context) (*SubgroupReader, error) {
	if err := s.WaitReady(ctx); err != nil {
		return nil, err
	}
	select {
	case r := <-s.subgroups:
		return r, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.wt.Done():
		return nil, webtransport.ErrSessionClosed
	}
}

func (r *SubgroupReader) Close() error { return r.stream.Close() }

func (r *SubgroupReader) Next(ctx context.Context) (Object, error) {
	stop := context.AfterFunc(ctx, func() { _ = r.stream.CancelRead(1) })
	defer stop()
	o, err := r.readObject()
	if err != nil && err != io.EOF {
		if ctx.Err() != nil {
			return Object{}, ctx.Err()
		}
		if _, reset := r.stream.ResetCode(); !reset {
			r.session.fail(err)
		}
	}
	return o, err
}

func (r *SubgroupReader) readObject() (o Object, err error) {
	delta, err := readStreamVarint(r.reader)
	if err != nil {
		return o, err
	}
	if r.terminal {
		return o, ErrProtocol
	}
	defer func() {
		if err == io.EOF {
			err = ErrTruncated
		}
	}()
	o.Location.Group = r.Header.GroupID
	o.Location.Object, err = NextObjectID(r.previous, delta, r.first)
	if err != nil {
		return o, err
	}
	if r.first && r.Header.SubgroupIDMode == 1 {
		r.Header.SubgroupID = o.Location.Object
	}
	o.FirstInSubgroup = r.first && r.Header.FirstObject
	o.TrackAlias = r.Header.TrackAlias
	o.SubgroupID = r.Header.SubgroupID
	o.Priority = r.Header.Priority
	o.DefaultPriority = r.Header.DefaultPriority
	if r.Header.Properties {
		b, e := readStreamBlob(r.reader)
		if e != nil {
			return o, e
		}
		if len(b) > 0 {
			if o.Properties, err = DecodeProperties(b); err != nil {
				return o, err
			}
		}
	}
	if o.Payload, err = readStreamBlob(r.reader); err != nil {
		return o, err
	}
	if len(o.Payload) == 0 {
		status, e := readStreamVarint(r.reader)
		if e != nil {
			return o, e
		}
		if status != StatusNormal {
			if len(o.Properties) > 0 || (status != StatusEndOfGroup && status != StatusEndOfTrack) {
				return o, ErrProtocol
			}
			r.terminal = true
		}
		o.Status = &status
	}
	r.previous, r.first = o.Location.Object, false
	return o, nil
}

// SendSubgroup writes one complete subgroup and a FIN. Object IDs in objects
// are encoded as deltas relative to the preceding object.
func (s *WebTransportAdapter) SendSubgroup(ctx context.Context, h SubgroupHeader, objects []SubgroupObject) error {
	header, err := h.MarshalBinary()
	if err != nil {
		return err
	}
	return s.sendData(ctx, header, func(w io.Writer) error {
		var id uint64
		for i, o := range objects {
			id, err = NextObjectID(id, o.IDDelta, i == 0)
			if err != nil {
				return err
			}
			if i != len(objects)-1 && o.Status != nil && *o.Status != StatusNormal {
				return ErrProtocol
			}
			b, err := o.MarshalBinary(h)
			if err != nil {
				return err
			}
			if _, err = writeFull(w, b); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *WebTransportAdapter) sendData(ctx context.Context, header []byte, write func(io.Writer) error) error {
	if err := s.WaitReady(ctx); err != nil {
		return err
	}
	stream, err := s.wt.OpenUniStream(ctx)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = stream.CancelWrite(1) })
	defer stop()
	if _, err = writeFull(stream, header); err == nil {
		err = write(stream)
	}
	if err != nil {
		if stream.CancelWrite(1) != nil {
			_ = stream.Close()
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return err
	}
	return stream.Close()
}

type pendingFetch struct {
	id         uint64
	started    bool
	ctx        context.Context
	descending bool
	done       chan fetchResult
}
type fetchResult struct {
	objects []Object
	err     error
}

func (s *WebTransportAdapter) receiveFetch(stream *webtransport.WebTransportStream) error {
	id, err := readStreamVarint(stream)
	if err != nil {
		return err
	}
	s.mu.Lock()
	pending := s.fetches[id]
	if pending == nil {
		s.mu.Unlock()
		// A cancelled request might still have an in-flight data stream.
		_ = stream.CancelRead(1)
		return nil
	}
	if pending.started {
		s.mu.Unlock()
		return fmt.Errorf("%w: duplicate FETCH stream", ErrProtocol)
	}
	pending.started = true
	s.mu.Unlock()
	stop := context.AfterFunc(pending.ctx, func() { _ = stream.CancelRead(1) })
	defer stop()
	var result fetchResult
	b, err := io.ReadAll(io.LimitReader(stream, maxStreamPayload+1))
	if err == nil {
		result.objects, err = ParseFetchObjects(b, pending.descending)
	}
	result.err = err
	pending.done <- result
	if errors.Is(err, ErrTruncated) || errors.Is(err, ErrProtocol) || errors.Is(err, ErrMalformed) {
		return err
	}
	if pending.ctx.Err() != nil {
		return nil
	}
	return err
}

// SendFetchStream sends exactly one response stream, including an empty stream
// when the requested interval contains no published objects.
func (s *WebTransportAdapter) SendFetchStream(ctx context.Context, requestID uint64, objects []Object, descending bool) error {
	body, err := EncodeFetchObjects(objects, descending)
	if err != nil {
		return err
	}
	header, err := EncodeFetchHeader(requestID)
	if err != nil {
		return err
	}
	return s.sendFetchBytes(ctx, header, body)
}
func (s *WebTransportAdapter) sendFetchBytes(ctx context.Context, header, body []byte) error {
	return s.sendData(ctx, header, func(w io.Writer) error { _, err := writeFull(w, body); return err })
}

// RequestError is the peer's REQUEST_ERROR response to a typed operation.
type RequestError struct {
	Code   uint64
	Reason string
}

func (e *RequestError) Error() string {
	return fmt.Sprintf("moqt: request rejected (%#x): %s", e.Code, e.Reason)
}

// Fetch requests an inclusive range. A nil end requests through the largest
// published object at the time of the request. The data stream may precede OK.
func (s *WebTransportAdapter) Fetch(ctx context.Context, name TrackName, start Location, end *Location, descending bool) (MessageFields, []Object, error) {
	filter, err := EncodeLocationFilter(start, end)
	if err != nil {
		return MessageFields{}, nil, err
	}
	params := []Parameter{filter}
	if descending {
		params = append(params, Parameter{Type: 0x22, Value: []byte{2}})
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := &pendingFetch{ctx: ctx, descending: descending, done: make(chan fetchResult, 1)}
	defer s.removeFetch(p)
	r, err := s.openRequest(ctx, MsgFetch, MessageFields{Namespace: name.Namespace, TrackName: name.Name, Parameters: params}, Draft22ParameterDecoder, p, true)
	if err != nil {
		return MessageFields{}, nil, err
	}
	f := r.Fields
	if r.Message.Type == MsgRequestError {
		return f, nil, &RequestError{Code: f.ErrorCode, Reason: f.Reason}
	}
	if locationCmp(f.EndLocation, start) < 0 || end != nil && locationCmp(f.EndLocation, *end) > 0 || len(f.Parameters) != 0 {
		s.fail(ErrProtocol)
		return f, nil, ErrProtocol
	}
	objects, err := s.waitFetch(p, start, f.EndLocation)
	return f, objects, err
}

// ReceiveSubgroup reads one complete subgroup for consumers that prefer a
// snapshot. Use AcceptSubgroup and Next for live or larger streams.
func (s *WebTransportAdapter) ReceiveSubgroup(ctx context.Context) (SubgroupHeader, []Object, error) {
	r, err := s.AcceptSubgroup(ctx)
	if err != nil {
		return SubgroupHeader{}, nil, err
	}
	return r.readAll(ctx)
}
func (r *SubgroupReader) readAll(ctx context.Context) (SubgroupHeader, []Object, error) {
	defer r.Close()
	var result []Object
	var size int
	for {
		o, err := r.Next(ctx)
		if errors.Is(err, io.EOF) {
			if n := len(result); n > 0 {
				if r.Header.EndOfGroup {
					result[0].groupEndStream = true
				}
				result[n-1].EndOfGroup = r.Header.EndOfGroup
				result[n-1].EndOfSubgroup = true
			}
			return r.Header, result, nil
		}
		if err != nil {
			return r.Header, nil, err
		}
		size += len(o.Payload)
		for _, p := range o.Properties {
			size += len(p.Bytes) + 16
		}
		if size > maxStreamPayload || len(result) >= maxStreamObjects {
			return r.Header, nil, ErrProtocol
		}
		result = append(result, o)
	}
}
