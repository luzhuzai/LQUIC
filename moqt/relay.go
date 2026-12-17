package moqt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/webtransport"
)

const (
	ErrorNotSupported   uint64 = 0x03
	ErrorInvalidFilter  uint64 = 0x36
	ErrorDoesNotExist   uint64 = 0x10
	ErrorInvalidRange   uint64 = 0x11
	ErrorUninterested   uint64 = 0x20
	PublishTrackEnded   uint64 = 0x02
	PublishTooFarBehind uint64 = 0x05
)

type relaySession struct {
	broker    *Broker
	adapter   *WebTransportAdapter
	mu        sync.Mutex
	published map[uint64]*publication
}

type publication struct {
	name       TrackName
	trackAlias uint64
	streams    uint64
	changed    chan struct{}
}

// ServeRelay attaches a started WebTransportAdapter to a shared Broker. It
// handles PUBLISH, SUBSCRIBE, TRACK_STATUS and standalone FETCH. The caller
// controls access to the broker when accepting WebTransport sessions. Run one
// instance per authorized session and cancel ctx to stop serving it.
func (b *Broker) ServeRelay(ctx context.Context, s *WebTransportAdapter) error {
	if err := s.WaitReady(ctx); err != nil {
		return err
	}
	r := &relaySession{broker: b, adapter: s, published: make(map[uint64]*publication)}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 1)
	fail := func(err error) {
		select {
		case failures <- err:
		default:
		}
	}
	var jobs sync.WaitGroup
	jobs.Go(func() {
		for {
			o, err := s.ReceiveObjectDatagram(ctx)
			if err != nil {
				fail(err)
				return
			}
			if err = r.ingest(o.TrackAlias, []Object{o}, false); err != nil {
				fail(err)
				return
			}
		}
	})
	jobs.Go(func() {
		for {
			reader, err := s.AcceptSubgroup(ctx)
			if err != nil {
				fail(err)
				return
			}
			jobs.Go(func() {
				h, objects, err := reader.readAll(ctx)
				if err != nil {
					if _, reset := reader.stream.ResetCode(); !reset && ctx.Err() == nil {
						fail(err)
					}
					return
				}
				if err = r.ingest(h.TrackAlias, objects, true); err != nil {
					fail(err)
				}
			})
		}
	})
	jobs.Go(func() {
		for {
			stream, err := s.wt.AcceptStream(ctx)
			if err != nil {
				fail(err)
				return
			}
			jobs.Go(func() {
				req, err := s.readRequest(ctx, stream, Draft22ParameterDecoder)
				if err == nil {
					err = r.handle(ctx, req)
				}
				if err != nil && ctx.Err() == nil {
					if _, reset := stream.ResetCode(); reset {
						return
					}
					if _, stopped := stream.StopCode(); stopped {
						return
					}
					if errors.Is(err, ErrProtocol) || errors.Is(err, ErrTruncated) || errors.Is(err, ErrMalformed) {
						fail(err)
					}
				}
			})
		}
	})
	var err error
	select {
	case err = <-failures:
	case <-s.wt.Done():
		err = webtransport.ErrSessionClosed
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	if errors.Is(err, ErrProtocol) || errors.Is(err, ErrTruncated) || errors.Is(err, ErrMalformed) {
		s.fail(err)
	} else {
		_ = s.wt.Close()
	}
	jobs.Wait()
	return err
}

func (r *relaySession) ingest(alias uint64, objects []Object, subgroup bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.published[alias]
	// Unknown aliases may be discarded (section 3.1.3.1), e.g. after a
	// subscription was cancelled or before its PUBLISH reached this session.
	if p == nil {
		return nil
	}
	b := r.broker
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.tracks[p.name.key()]
	if t == nil || t.Alias != p.trackAlias {
		return nil
	}
	for _, o := range objects {
		if _, err := b.publishLocked(p.name, o); err != nil {
			return err
		}
	}
	if subgroup {
		p.streams++
		select {
		case p.changed <- struct{}{}:
		default:
		}
	}
	return nil
}

func (req *IncomingRequest) send(typ MessageType, f MessageFields) error {
	data, err := f.MarshalMessage(typ)
	if err != nil {
		return err
	}
	_, err = writeFull(req.Stream, data)
	return err
}

func (req *IncomingRequest) reject(code uint64, reason string) error {
	return req.send(MsgRequestError, MessageFields{ErrorCode: code, Reason: reason})
}

// FinishPublish sends PUBLISH_DONE followed by FIN for a successful PUBLISH
// opened with OpenRequest. Count includes every data stream, not datagrams.
func (req *IncomingRequest) FinishPublish(count uint64) error {
	if err := req.send(MsgPublishDone, MessageFields{StatusCode: PublishTrackEnded, StreamCount: count}); err != nil {
		return err
	}
	return req.Stream.Close()
}

// ReadResponse reads a follow-up on a live request stream, such as PUBLISH_DONE.
func (req *IncomingRequest) ReadResponse(ctx context.Context) (Message, MessageFields, error) {
	stop := context.AfterFunc(ctx, func() { _ = req.Stream.CancelRead(1) })
	defer stop()
	m, err := readStreamMessage(req.Stream)
	if err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return Message{}, MessageFields{}, err
	}
	f, err := DecodeMessageFields(m, Draft22ParameterDecoder)
	return m, f, err
}

func (r *relaySession) handle(ctx context.Context, req *IncomingRequest) error {
	defer req.Stream.Close()
	stop := context.AfterFunc(ctx, func() { _ = req.Stream.CancelWrite(1); _ = req.Stream.CancelRead(1) })
	defer stop()
	f := req.Fields
	name := TrackName{Namespace: f.Namespace, Name: f.TrackName}
	if len(name.Namespace) > 0 && string(name.Namespace[0]) == ".session" {
		return req.reject(ErrorDoesNotExist, "session-local track")
	}
	for _, p := range f.Parameters {
		if p.Type == 0x23 && req.Message.Type != MsgSubscribe {
			return ErrProtocol
		}
		if p.Type >= 0x25 && p.Type <= 0x29 {
			return req.reject(ErrorInvalidFilter, "range filters not supported by relay")
		}
	}
	switch req.Message.Type {
	case MsgPublish:
		return r.publish(ctx, req, name)
	case MsgSubscribe:
		return r.subscribe(ctx, req, name)
	case MsgFetch, MsgTrackStatus:
		b := r.broker
		b.mu.RLock()
		t := b.tracks[name.key()]
		if t == nil {
			b.mu.RUnlock()
			return req.reject(ErrorDoesNotExist, "track not found")
		}
		if req.Message.Type == MsgTrackStatus {
			response := trackFields(t)
			b.mu.RUnlock()
			return req.send(MsgRequestOK, response)
		}
		start, end, err := resolveRange(f.Parameters, t.Largest)
		descending := false
		for _, p := range f.Parameters {
			if p.Type == 0x22 {
				descending = p.Value[0] == 2
			}
		}
		var response MessageFields
		var objects []Object
		if err == nil {
			response, objects, err = fetchLocked(t, start, end, descending)
		}
		b.mu.RUnlock()
		if errors.Is(err, ErrInvalidRange) {
			return req.reject(ErrorInvalidRange, "no objects published through start location")
		}
		if err != nil {
			return err
		}
		body, err := EncodeFetchObjects(objects, descending)
		if err != nil {
			return req.reject(0x09, "FETCH response exceeds local limits")
		}
		header, err := EncodeFetchHeader(f.RequestID)
		if err != nil {
			return err
		}
		if err = req.send(MsgFetchOK, response); err != nil {
			return err
		}
		if err = req.Stream.Close(); err != nil {
			return err
		}
		return r.adapter.sendFetchBytes(ctx, header, body)
	default:
		return req.reject(ErrorNotSupported, "request not implemented by this relay")
	}
}

func trackFields(t *Track) MessageFields {
	f := MessageFields{TrackProperties: cloneKVs(t.Properties)}
	if t.Largest != nil {
		p, _ := EncodeLocationParameter(9, *t.Largest)
		f.Parameters = []Parameter{p}
	}
	return f
}

func (r *relaySession) publish(ctx context.Context, req *IncomingRequest, name TrackName) error {
	b := r.broker
	alias := req.Fields.TrackAlias
	r.mu.Lock()
	if old := r.published[alias]; old != nil && old.name.key() != name.key() {
		r.mu.Unlock()
		r.adapter.failWithCode(ErrProtocol, 5)
		return ErrProtocol
	}
	id, err := b.PublishTrack(name, req.Fields.TrackProperties)
	if err != nil {
		r.mu.Unlock()
		return req.reject(ErrorUninterested, err.Error())
	}
	p := &publication{name: name, trackAlias: id, changed: make(chan struct{}, 1)}
	r.published[alias] = p
	r.mu.Unlock()
	ended := false
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		delete(r.published, alias)
		b.mu.Lock()
		defer b.mu.Unlock()
		if t := b.tracks[name.key()]; t != nil && t.Alias == id {
			t.Ended = ended
			b.closeSubscriptions(name)
			if !ended {
				delete(b.tracks, name.key())
			}
		}
	}()
	if err = req.send(MsgRequestOK, MessageFields{}); err != nil {
		return err
	}
	m, done, err := req.ReadResponse(ctx)
	if err != nil {
		return err
	}
	if m.Type != MsgPublishDone {
		return ErrProtocol
	}
	// PUBLISH_DONE may overtake the last data stream. Retain the upstream
	// alias and cache until all announced streams have arrived, with a bound.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	for {
		r.mu.Lock()
		n := p.streams
		r.mu.Unlock()
		if n > done.StreamCount {
			return ErrProtocol
		}
		if n == done.StreamCount {
			ended = done.StatusCode == PublishTrackEnded
			return nil
		}
		select {
		case <-p.changed:
		case <-timer.C:
			ended = done.StatusCode == PublishTrackEnded
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (b *Broker) subscribeLive(name TrackName, request MessageFields) (*Subscription, MessageFields, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.tracks[name.key()]
	if t == nil {
		return nil, MessageFields{}, ErrTrackNotFound
	}
	params := request.Parameters
	start, end, err := resolveRange(params, t.Largest)
	if err != nil {
		return nil, MessageFields{}, err
	}
	for {
		b.nextSubscription++
		if b.subs[b.nextSubscription] == nil {
			break
		}
	}
	sub, err := b.subscribeLocked(b.nextSubscription, name, &start, end, 256, true)
	if err != nil {
		return nil, MessageFields{}, err
	}
	for _, p := range params {
		if p.Type == 0x10 {
			sub.Paused = p.Value[0] == 0
		}
	}
	sub.fill, err = fillLocked(t, sub, request)
	if err != nil {
		delete(b.subs, sub.ID)
		return nil, MessageFields{}, err
	}
	f := trackFields(t)
	f.TrackAlias, f.HasTrackAlias = sub.ID, true
	if t.Ended {
		sub.closed = true
		close(sub.Objects)
		delete(b.subs, sub.ID)
	}
	return sub, f, nil
}

func (r *relaySession) subscribe(ctx context.Context, req *IncomingRequest, name TrackName) error {
	b := r.broker
	sub, response, err := b.subscribeLive(name, req.Fields)
	if errors.Is(err, errUnsupportedFilter) {
		return req.reject(ErrorInvalidFilter, err.Error())
	}
	if errors.Is(err, ErrTrackNotFound) {
		return req.reject(ErrorDoesNotExist, "track not found")
	}
	if errors.Is(err, ErrInvalidRange) {
		return req.reject(ErrorInvalidRange, err.Error())
	}
	if err != nil {
		return err
	}
	defer b.Unsubscribe(sub.ID)
	if err = req.send(MsgSubscribeOK, response); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var stopped <-chan struct{}
	if st, ok := req.Stream.Stream.(interface{ WriteAborted() <-chan struct{} }); ok {
		stopped = st.WriteAborted()
	}
	updates := make(chan MessageFields)
	updateErr := make(chan error, 1)
	go func() {
		for {
			msg, fields, err := req.ReadResponse(ctx)
			if err == io.EOF {
				return
			} // FIN does not cancel a subscription.
			if err == nil && msg.Type != MsgRequestUpdate {
				err = ErrProtocol
			}
			if err != nil {
				updateErr <- err
				return
			}
			select {
			case updates <- fields:
			case <-ctx.Done():
				return
			}
		}
	}()
	sender := subgroupSender{adapter: r.adapter, alias: response.TrackAlias, open: make(map[subgroupKey]*outgoingSubgroup)}
	defer sender.reset()
	go func() {
		select {
		case <-stopped:
			cancel()
		case <-ctx.Done():
		}
	}()
	var fills sync.WaitGroup
	defer func() { cancel(); fills.Wait() }()
	sendFill := func() {
		if sub.fill == nil {
			return
		}
		f := sub.fill
		sub.fill = nil
		sender.count++
		fills.Go(func() {
			header, _ := EncodeFetchHeader(f.requestID)
			body, err := EncodeFetchObjects(f.objects, f.descending)
			if err == nil {
				_ = r.adapter.sendFetchBytes(ctx, header, body)
				return
			}
			// An unsatisfiable fill must still open and reset its data stream.
			stream, e := r.adapter.wt.OpenUniStream(ctx)
			if e == nil {
				if _, e = writeFull(stream, header); e == nil {
					_ = stream.CancelWriteAt(9, uint64(len(header)))
				} else {
					_ = stream.CancelWrite(9)
				}
			}
		})
	}
	sendFill()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-stopped:
			return nil
		case err := <-updateErr:
			return err
		case f := <-updates:
			if err := r.update(req, sub, f); err != nil {
				return err
			}
			sendFill()
		case o, ok := <-sub.Objects:
			if !ok {
				status := uint64(PublishTrackEnded)
				if sub.lagged {
					status = PublishTooFarBehind
					sender.reset()
				} else if err := sender.finish(); err != nil {
					return err
				}
				fills.Wait()
				return req.send(MsgPublishDone, MessageFields{StatusCode: status, StreamCount: sender.count})
			}
			if err := sender.write(ctx, o); err != nil {
				return err
			}
		}
	}
}

func (r *relaySession) update(req *IncomingRequest, sub *Subscription, f MessageFields) error {
	role := ClientEndpoint
	if r.adapter.role == ClientEndpoint {
		role = ServerEndpoint
	}
	if err := r.adapter.state.ValidateRequestID(role, f.RequestID); err != nil {
		r.adapter.failWithCode(err, SessionErrorInvalidRequestID)
		return err
	}
	b := r.broker
	b.mu.Lock()
	t := b.tracks[sub.Track.key()]
	if t == nil || sub.closed {
		b.mu.Unlock()
		return nil
	}
	updated := *sub
	for _, p := range f.Parameters {
		switch p.Type {
		case 0x23, 0x22:
		case 0x10:
			updated.Paused = p.Value[0] == 0
		case 0x21:
			start, end, err := resolveRange(f.Parameters, t.Largest)
			if err != nil {
				b.mu.Unlock()
				return err
			}
			updated.Start, updated.End = &start, end
		default:
			b.mu.Unlock()
			return req.reject(ErrorNotSupported, fmt.Sprintf("unsupported update parameter %#x", p.Type))
		}
	}
	fill, err := fillLocked(t, &updated, f)
	if err != nil {
		b.mu.Unlock()
		if errors.Is(err, errUnsupportedFilter) {
			return req.reject(ErrorInvalidFilter, err.Error())
		}
		return err
	}
	sub.Start, sub.End, sub.Paused, sub.fill = updated.Start, updated.End, updated.Paused, fill
	response := trackFields(t)
	response.TrackProperties = nil
	b.mu.Unlock()
	return req.send(MsgRequestOK, response)
}

type subgroupKey struct{ group, subgroup uint64 }
type outgoingSubgroup struct {
	stream *webtransport.WebTransportStream
	header SubgroupHeader
	last   uint64
}
type subgroupSender struct {
	adapter      *WebTransportAdapter
	alias, count uint64
	open         map[subgroupKey]*outgoingSubgroup
}

func (s *subgroupSender) write(ctx context.Context, o Object) error {
	o.TrackAlias = s.alias
	if o.Datagram {
		return s.adapter.SendObjectDatagram(o, false)
	}
	key := subgroupKey{o.Location.Group, o.SubgroupID}
	g := s.open[key]
	delta := o.Location.Object
	if g == nil {
		h := SubgroupHeader{TrackAlias: s.alias, GroupID: key.group, SubgroupID: key.subgroup, SubgroupIDMode: 2, Priority: o.Priority, Properties: true, EndOfGroup: o.EndOfGroup || o.groupEndStream, FirstObject: o.FirstInSubgroup}
		header, err := h.MarshalBinary()
		if err != nil {
			return err
		}
		stream, err := s.adapter.wt.OpenUniStream(ctx)
		if err != nil {
			return err
		}
		g = &outgoingSubgroup{stream: stream, header: h}
		s.open[key] = g
		s.count++
		stopHeader := context.AfterFunc(ctx, func() { _ = g.stream.CancelWrite(1) })
		defer stopHeader()
		if _, err = writeFull(g.stream, header); err != nil {
			return err
		}
	} else {
		if g.last >= o.Location.Object || g.header.Priority != o.Priority {
			return ErrProtocol
		}
		delta -= g.last + 1
	}
	obj := SubgroupObject{IDDelta: delta, Properties: o.Properties, Payload: o.Payload, Status: o.Status}
	if len(obj.Payload) == 0 && obj.Status == nil {
		obj.Status = new(uint64)
	}
	data, err := obj.MarshalBinary(g.header)
	if err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = g.stream.CancelWrite(1) })
	defer stop()
	if _, err = writeFull(g.stream, data); err != nil {
		return err
	}
	g.last = o.Location.Object
	if o.EndOfSubgroup || o.EndOfGroup || o.Status != nil && *o.Status != StatusNormal {
		delete(s.open, key)
		return g.stream.Close()
	}
	return nil
}

func (s *subgroupSender) reset() {
	for key, g := range s.open {
		_ = g.stream.CancelWrite(1)
		delete(s.open, key)
	}
}

func (s *subgroupSender) finish() error {
	for key, g := range s.open {
		if err := g.stream.Close(); err != nil {
			return err
		}
		delete(s.open, key)
	}
	return nil
}
