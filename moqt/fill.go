package moqt

import (
	"context"
	"errors"

	"github.com/luzhuzai/LQUIC/webtransport"
)

// SubscribeWithFill starts live delivery at the next object and fetches the
// prior range, avoiding the race between separate FETCH and SUBSCRIBE calls.
// The returned stream remains open for updates and PUBLISH_DONE.
func (s *WebTransportAdapter) SubscribeWithFill(ctx context.Context, name TrackName, start Location, descending bool) (*IncomingRequest, []Object, error) {
	loc, err := EncodeLocationFilter(start, nil)
	if err != nil {
		return nil, nil, err
	}
	params := []Parameter{loc}
	if descending {
		params = append(params, Parameter{Type: 0x22, Value: []byte{2}})
	}
	nested, err := EncodeParameters(params)
	if err != nil {
		return nil, nil, err
	}
	fill, err := EncodeLengthPrefixedParameter(0x23, nested)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	p := &pendingFetch{ctx: ctx, descending: descending, done: make(chan fetchResult, 1)}
	defer s.removeFetch(p)
	f := MessageFields{Namespace: name.Namespace, TrackName: name.Name, Parameters: []Parameter{{Type: 0x21, Value: []byte{5}}, fill}}
	r, err := s.openRequest(ctx, MsgSubscribe, f, Draft22ParameterDecoder, p, false)
	if err != nil {
		return nil, nil, err
	}
	if r.Message.Type == MsgRequestError {
		_ = r.Stream.Close()
		return nil, nil, &RequestError{Code: r.Fields.ErrorCode, Reason: r.Fields.Reason}
	}
	for _, param := range r.Fields.Parameters {
		if param.Type != 9 {
			continue
		}
		off := 0
		end, err := readLocation(param.Value, &off)
		if err != nil {
			return r, nil, err
		}
		if locationCmp(start, end) > 0 {
			return r, nil, nil
		}
		objects, err := s.waitFetch(p, start, end)
		return r, objects, err
	}
	return r, nil, nil
}

// UpdateSubscription sends one REQUEST_UPDATE and reads its response. Serialize
// these calls with ReadResponse on the same stream.
func (s *WebTransportAdapter) UpdateSubscription(ctx context.Context, req *IncomingRequest, params []Parameter) (Message, MessageFields, error) {
	id, err := s.state.NextRequestID()
	if err != nil {
		return Message{}, MessageFields{}, err
	}
	stop := context.AfterFunc(ctx, func() { _ = req.Stream.CancelWrite(1) })
	defer stop()
	if err = req.send(MsgRequestUpdate, MessageFields{RequestID: id, Parameters: params}); err != nil {
		return Message{}, MessageFields{}, err
	}
	m, f, err := req.ReadResponse(ctx)
	f.RequestID = id
	return m, f, err
}

func (s *WebTransportAdapter) removeFetch(p *pendingFetch) {
	s.mu.Lock()
	if s.fetches[p.id] == p {
		delete(s.fetches, p.id)
	}
	s.mu.Unlock()
}

func (s *WebTransportAdapter) waitFetch(p *pendingFetch, start, end Location) ([]Object, error) {
	select {
	case result := <-p.done:
		for _, o := range result.objects {
			if locationCmp(o.Location, start) < 0 || locationCmp(o.Location, end) > 0 {
				s.fail(ErrProtocol)
				return nil, ErrProtocol
			}
		}
		return result.objects, result.err
	case <-p.ctx.Done():
		return nil, p.ctx.Err()
	case <-s.wt.Done():
		return nil, webtransport.ErrSessionClosed
	}
}

type fillSnapshot struct {
	requestID  uint64
	objects    []Object
	descending bool
}

// A fill has its own parameter scope bounded by byte length, without a
// containing message's parameter count.
func decodeFillParams(b []byte) ([]Parameter, error) {
	off := 0
	data, err := readLengthPrefixed(b, &off)
	if err != nil || off != len(b) {
		return nil, ErrProtocol
	}
	off = 0
	var out []Parameter
	var typ uint64
	for off < len(data) {
		d, err := readVarint(data, &off)
		if err != nil || d == 0 || d > MaxVarInt-typ {
			return nil, ErrProtocol
		}
		typ += d
		switch typ {
		case 0x0a, 0x20, 0x21, 0x22:
		case 0x25, 0x26, 0x27, 0x28:
			return nil, errUnsupportedFilter
		default:
			return nil, ErrProtocol
		}
		v, n, err := Draft22ParameterDecoder(typ, data[off:])
		if err != nil {
			return nil, err
		}
		off += n
		out = append(out, Parameter{Type: typ, Value: v})
	}
	return out, nil
}

var errUnsupportedFilter = errors.New("moqt: range filters not negotiated")

func fillLocked(t *Track, sub *Subscription, f MessageFields) (*fillSnapshot, error) {
	var data []byte
	desc := false
	for _, p := range f.Parameters {
		if p.Type == 0x23 {
			data = p.Value
		}
		if p.Type == 0x22 {
			desc = p.Value[0] == 2
		}
	}
	if data == nil {
		return nil, nil
	}
	params, err := decodeFillParams(data)
	if err != nil {
		return nil, err
	}
	if sub.Paused || t.Largest == nil {
		return nil, nil
	}
	start, end := *sub.Start, sub.End
	for _, p := range params {
		switch p.Type {
		case 0x21:
			start, end, err = resolveRange(params, t.Largest)
			if err != nil {
				return nil, err
			}
		case 0x22:
			desc = p.Value[0] == 2
		}
	}
	if locationCmp(start, *t.Largest) > 0 {
		return nil, nil
	}
	_, objects, err := fetchLocked(t, start, end, desc)
	if err != nil {
		return nil, err
	}
	return &fillSnapshot{requestID: f.RequestID, objects: objects, descending: desc}, nil
}
