package moqt

import (
	"fmt"
	"unicode/utf8"
)

// MessageFields is a typed view over the shared fields used by draft-22
// requests and responses. Parameters contain their type-specific encoded
// values; DecodeMessageFields requires a decoder for the negotiated parameter
// registry and rejects unknown parameter types.
type MessageFields struct {
	RequestID       uint64
	Namespace       Namespace
	TrackName       []byte
	TrackAlias      uint64
	HasTrackAlias   bool
	Parameters      []Parameter
	TrackProperties []KeyValue
	EndOfTrack      bool
	EndLocation     Location
	StatusCode      uint64
	ErrorCode       uint64
	RetryInterval   uint64
	Redirect        *Redirect
	StreamCount     uint64
	Reason          string
	NewSessionURI   string
	Timeout         uint64
}

const ErrorRedirect uint64 = 0x34

type Redirect struct {
	ConnectURI string
	Namespace  Namespace
	TrackName  []byte
}

func (r Redirect) appendTo(dst []byte) ([]byte, error) {
	if len(r.ConnectURI) > 8192 || len(r.TrackName) > 4096 {
		return nil, ErrProtocol
	}
	if _, err := r.Namespace.appendTo(nil); err != nil {
		return nil, err
	}
	if len(r.TrackName) > 4096-namespaceBytes(r.Namespace) {
		return nil, ErrProtocol
	}
	var err error
	dst, err = appendLengthPrefixed(dst, []byte(r.ConnectURI))
	if err != nil {
		return nil, err
	}
	dst, err = r.Namespace.appendTo(dst)
	if err != nil {
		return nil, err
	}
	return appendLengthPrefixed(dst, r.TrackName)
}

func readRedirect(src []byte, off *int) (Redirect, error) {
	u, err := readLengthPrefixed(src, off)
	if err != nil {
		return Redirect{}, err
	}
	if len(u) > 8192 {
		return Redirect{}, ErrProtocol
	}
	ns, err := readNamespace(src, off)
	if err != nil {
		return Redirect{}, err
	}
	name, err := readLengthPrefixed(src, off)
	if err != nil {
		return Redirect{}, err
	}
	if len(name) > 4096-namespaceBytes(ns) {
		return Redirect{}, ErrProtocol
	}
	return Redirect{ConnectURI: string(u), Namespace: ns, TrackName: name}, nil
}

func (f MessageFields) MarshalBody(t MessageType) ([]byte, error) {
	b := make([]byte, 0, 128)
	var err error
	appendID := func() error { var e error; b, e = appendVarint(b, f.RequestID); return e }
	appendNS := func() error { var e error; b, e = f.Namespace.appendTo(b); return e }
	appendName := func() error {
		var e error
		if len(f.TrackName) > 4096-namespaceBytes(f.Namespace) {
			return ErrProtocol
		}
		b, e = appendLengthPrefixed(b, f.TrackName)
		return e
	}
	appendParams := func() error {
		var e error
		b, e = appendVarint(b, uint64(len(f.Parameters)))
		if e != nil {
			return e
		}
		var p []byte
		p, e = EncodeParameters(f.Parameters)
		if e != nil {
			return e
		}
		b = append(b, p...)
		return nil
	}
	appendProps := func() error {
		var p []byte
		p, err = EncodeProperties(f.TrackProperties)
		if err == nil {
			b = append(b, p...)
		}
		return err
	}
	switch t {
	case MsgSubscribe, MsgFetch, MsgTrackStatus:
		if err = appendID(); err == nil {
			err = appendNS()
		}
		if err == nil {
			err = appendName()
		}
		if err == nil {
			err = appendParams()
		}
	case MsgPublish:
		if !f.HasTrackAlias {
			return nil, fmt.Errorf("%w: PUBLISH requires Track Alias", ErrMalformed)
		}
		if err = appendID(); err == nil {
			err = appendNS()
		}
		if err == nil {
			err = appendName()
		}
		if err == nil {
			b, err = appendVarint(b, f.TrackAlias)
		}
		if err == nil {
			err = appendParams()
		}
		if err == nil {
			err = appendProps()
		}
	case MsgPublishNamespace, MsgSubscribeNamespace, MsgSubscribeTracks:
		if err = appendID(); err == nil {
			err = appendNS()
		}
		if err == nil {
			err = appendParams()
		}
	case MsgRequestUpdate:
		if err = appendID(); err == nil {
			err = appendParams()
		}
	case MsgRequestOK:
		if err = appendParams(); err == nil {
			err = appendProps()
		}
	case MsgRequestError:
		b, err = appendVarint(b, f.ErrorCode)
		if err == nil {
			b, err = appendVarint(b, f.RetryInterval)
		}
		if err == nil {
			b, err = appendReason(b, f.Reason)
		}
		if err == nil && f.ErrorCode == ErrorRedirect {
			if f.Redirect == nil {
				return nil, ErrProtocol
			}
			b, err = f.Redirect.appendTo(b)
		} else if err == nil && f.Redirect != nil {
			return nil, ErrProtocol
		}
	case MsgSubscribeOK:
		if !f.HasTrackAlias {
			return nil, fmt.Errorf("%w: SUBSCRIBE_OK requires Track Alias", ErrMalformed)
		}
		b, err = appendVarint(b, f.TrackAlias)
		if err == nil {
			err = appendParams()
		}
		if err == nil {
			err = appendProps()
		}
	case MsgFetchOK:
		if f.EndOfTrack {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
		b, err = f.EndLocation.appendTo(b)
		if err == nil {
			err = appendParams()
		}
		if err == nil {
			err = appendProps()
		}
	case MsgPublishStateNotify:
		err = appendParams()
	case MsgGoAway:
		if len(f.NewSessionURI) > 8192 {
			return nil, ErrProtocol
		}
		b, err = appendLengthPrefixed(b, []byte(f.NewSessionURI))
		if err == nil {
			b, err = appendVarint(b, f.Timeout)
		}
	case MsgPublishDone:
		b, err = appendVarint(b, f.StatusCode)
		if err == nil {
			b, err = appendVarint(b, f.StreamCount)
		}
		if err == nil {
			b, err = appendReason(b, f.Reason)
		}
	case MsgNamespace, MsgNamespaceDone:
		err = appendNS()
	case MsgPublishSkipped:
		err = appendNS()
		if err == nil {
			err = appendName()
		}
	default:
		return nil, fmt.Errorf("%w: no typed body codec for message %#x", ErrProtocol, uint64(t))
	}
	return b, err
}

func (f MessageFields) MarshalMessage(t MessageType) ([]byte, error) {
	body, err := f.MarshalBody(t)
	if err != nil {
		return nil, err
	}
	return (Message{Type: t, Body: body}).MarshalBinary()
}

func appendReason(dst []byte, reason string) ([]byte, error) {
	if len(reason) > 1024 || !utf8.ValidString(reason) {
		return nil, fmt.Errorf("%w: invalid reason phrase", ErrProtocol)
	}
	return appendLengthPrefixed(dst, []byte(reason))
}

func decodeParamsAndProps(src []byte, off *int, decoder ParameterDecoder, withProperties bool) ([]Parameter, []KeyValue, error) {
	count, err := readVarint(src, off)
	if err != nil {
		return nil, nil, err
	}
	params, consumed, err := decodeParameterPrefix(src[*off:], count, decoder)
	if err != nil {
		return nil, nil, err
	}
	*off += consumed
	if withProperties {
		props, err := DecodeProperties(src[*off:])
		if err != nil {
			return nil, nil, err
		}
		*off = len(src)
		return params, props, nil
	}
	if *off != len(src) {
		return nil, nil, ErrProtocol
	}
	return params, nil, nil
}

func decodeParameterPrefix(data []byte, count uint64, decoder ParameterDecoder) ([]Parameter, int, error) {
	if count > uint64(len(data))+1 || count > uint64(maxInt) {
		return nil, 0, ErrTruncated
	}
	off := 0
	prev := uint64(0)
	out := make([]Parameter, 0, int(count))
	for i := uint64(0); i < count; i++ {
		d, e := readVarint(data, &off)
		if e != nil {
			return nil, 0, e
		}
		if d > ^uint64(0)-prev {
			return nil, 0, ErrProtocol
		}
		typ := prev + d
		if i > 0 && typ <= prev {
			return nil, 0, ErrProtocol
		}
		if decoder == nil {
			return nil, 0, fmt.Errorf("%w: no parameter decoder", ErrProtocol)
		}
		v, n, e := decoder(typ, data[off:])
		if e != nil {
			return nil, 0, e
		}
		if n < 0 || n > len(data)-off {
			return nil, 0, ErrMalformed
		}
		out = append(out, Parameter{Type: typ, Value: append([]byte(nil), v...)})
		off += n
		prev = typ
	}
	return out, off, nil
}

func DecodeMessageFields(m Message, decoder ParameterDecoder) (MessageFields, error) {
	f := MessageFields{}
	src := m.Body
	off := 0
	var err error
	readID := func() error { f.RequestID, err = readVarint(src, &off); return err }
	readNS := func() error { f.Namespace, err = readNamespace(src, &off); return err }
	readName := func() error {
		f.TrackName, err = readLengthPrefixed(src, &off)
		if err == nil && len(f.TrackName) > 4096-namespaceBytes(f.Namespace) {
			err = ErrProtocol
		}
		return err
	}
	readParams := func(props bool) error {
		f.Parameters, f.TrackProperties, err = decodeParamsAndProps(src, &off, decoder, props)
		return err
	}
	switch m.Type {
	case MsgSubscribe, MsgFetch, MsgTrackStatus:
		if err = readID(); err == nil {
			err = readNS()
		}
		if err == nil {
			err = readName()
		}
		if err == nil {
			err = readParams(false)
		}
	case MsgPublish:
		if err = readID(); err == nil {
			err = readNS()
		}
		if err == nil {
			err = readName()
		}
		if err == nil {
			f.TrackAlias, err = readVarint(src, &off)
			f.HasTrackAlias = err == nil
		}
		if err == nil {
			err = readParams(true)
		}
	case MsgPublishNamespace, MsgSubscribeNamespace, MsgSubscribeTracks:
		if err = readID(); err == nil {
			err = readNS()
		}
		if err == nil {
			err = readParams(false)
		}
	case MsgRequestUpdate:
		if err = readID(); err == nil {
			err = readParams(false)
		}
	case MsgRequestOK:
		err = readParams(true)
	case MsgRequestError:
		f.ErrorCode, err = readVarint(src, &off)
		if err == nil {
			f.RetryInterval, err = readVarint(src, &off)
		}
		if err == nil {
			var r []byte
			r, err = readLengthPrefixed(src, &off)
			if err == nil && len(r) > 1024 {
				err = ErrProtocol
			}
			if err == nil && !utf8.Valid(r) {
				err = ErrProtocol
			}
			f.Reason = string(r)
		}
		if err == nil && f.ErrorCode == ErrorRedirect {
			var red Redirect
			red, err = readRedirect(src, &off)
			if err == nil {
				f.Redirect = &red
			}
		}
	case MsgSubscribeOK:
		f.TrackAlias, err = readVarint(src, &off)
		f.HasTrackAlias = err == nil
		if err == nil {
			err = readParams(true)
		}
	case MsgFetchOK:
		var v []byte
		v, err = readFixed(src, &off, 1)
		if err == nil && v[0] > 1 {
			err = ErrProtocol
		}
		if err == nil {
			f.EndOfTrack = v[0] == 1
		}
		if err == nil {
			f.EndLocation, err = readLocation(src, &off)
		}
		if err == nil {
			err = readParams(true)
		}
	case MsgPublishStateNotify:
		err = readParams(false)
	case MsgGoAway:
		var u []byte
		u, err = readLengthPrefixed(src, &off)
		if err == nil && len(u) > 8192 {
			err = ErrProtocol
		}
		f.NewSessionURI = string(u)
		if err == nil {
			f.Timeout, err = readVarint(src, &off)
		}
	case MsgPublishDone:
		f.StatusCode, err = readVarint(src, &off)
		if err == nil {
			f.StreamCount, err = readVarint(src, &off)
		}
		if err == nil {
			var r []byte
			r, err = readLengthPrefixed(src, &off)
			if err == nil && len(r) > 1024 {
				err = ErrProtocol
			}
			if err == nil && !utf8.Valid(r) {
				err = ErrProtocol
			}
			f.Reason = string(r)
		}
	case MsgNamespace, MsgNamespaceDone:
		err = readNS()
	case MsgPublishSkipped:
		if err = readNS(); err == nil {
			err = readName()
		}
	default:
		return f, fmt.Errorf("%w: no typed body codec", ErrProtocol)
	}
	if err != nil {
		return f, err
	}
	if off != len(src) {
		return f, fmt.Errorf("%w: trailing message body", ErrProtocol)
	}
	return f, nil
}

func namespaceBytes(n Namespace) int {
	total := 0
	for _, p := range n {
		total += len(p)
	}
	return total
}
