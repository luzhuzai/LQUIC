package moqt

import "fmt"

type MessageType uint64

const (
	MsgRequestUpdate      MessageType = 0x2
	MsgSubscribe          MessageType = 0x3
	MsgSubscribeOK        MessageType = 0x4
	MsgRequestError       MessageType = 0x5
	MsgPublishNamespace   MessageType = 0x6
	MsgRequestOK          MessageType = 0x7
	MsgNamespace          MessageType = 0x8
	MsgPublishDone        MessageType = 0xb
	MsgTrackStatus        MessageType = 0xd
	MsgNamespaceDone      MessageType = 0xe
	MsgPublishSkipped     MessageType = 0xf
	MsgGoAway             MessageType = 0x10
	MsgFetch              MessageType = 0x16
	MsgFetchOK            MessageType = 0x18
	MsgPublish            MessageType = 0x1d
	MsgPublishStateNotify MessageType = 0x22
	MsgSetup              MessageType = 0x2f00
	MsgSubscribeNamespace MessageType = 0x50
	MsgSubscribeTracks    MessageType = 0x51
)

// Message is one draft-22 control/request message. Body is the message-specific
// encoding; decoding validates the envelope and deliberately leaves semantics
// to the typed codecs and session state machine.
type Message struct {
	Type MessageType
	Body []byte
}

func (m Message) MarshalBinary() ([]byte, error) {
	if !knownMessageType(m.Type) {
		return nil, fmt.Errorf("%w: unknown message type %#x", ErrProtocol, uint64(m.Type))
	}
	if len(m.Body) > int(^uint16(0)) {
		return nil, fmt.Errorf("%w: control body exceeds 65535 bytes", ErrMalformed)
	}
	b, err := appendVarint(nil, uint64(m.Type))
	if err != nil {
		return nil, err
	}
	b = appendUint16(b, uint16(len(m.Body)))
	b = append(b, m.Body...)
	return b, nil
}

func ParseMessage(src []byte) (Message, int, error) {
	off := 0
	t, err := readVarint(src, &off)
	if err != nil {
		return Message{}, 0, err
	}
	b, err := readFixed(src, &off, 2)
	if err != nil {
		return Message{}, 0, err
	}
	n := int(uint16(b[0])<<8 | uint16(b[1]))
	body, err := readFixed(src, &off, n)
	if err != nil {
		return Message{}, 0, err
	}
	if !knownMessageType(MessageType(t)) {
		return Message{}, 0, fmt.Errorf("%w: unknown message type %#x", ErrProtocol, t)
	}
	return Message{Type: MessageType(t), Body: append([]byte(nil), body...)}, off, nil
}

// ParseMessages decodes a concatenated stream of control messages.
func ParseMessages(src []byte) ([]Message, error) {
	var out []Message
	for off := 0; off < len(src); {
		m, n, err := ParseMessage(src[off:])
		if err != nil {
			return nil, err
		}
		out = append(out, m)
		off += n
	}
	return out, nil
}

func knownMessageType(t MessageType) bool {
	switch t {
	case MsgRequestUpdate, MsgSubscribe, MsgSubscribeOK, MsgRequestError, MsgPublishNamespace,
		MsgRequestOK, MsgNamespace, MsgPublishDone, MsgTrackStatus, MsgNamespaceDone,
		MsgPublishSkipped, MsgGoAway, MsgFetch, MsgFetchOK, MsgPublish,
		MsgPublishStateNotify, MsgSetup, MsgSubscribeNamespace, MsgSubscribeTracks:
		return true
	default:
		return false
	}
}

// KeyValue is the draft's shared Setup Option / Property representation.
// Even Type values contain exactly one vi64; odd Types contain opaque bytes.
type KeyValue struct {
	Type    uint64
	Integer uint64
	Bytes   []byte
}

func appendKeyValues(dst []byte, values []KeyValue, delta bool, allowRepeatedAuthorization ...bool) ([]byte, error) {
	var previous uint64
	allowRepeat := len(allowRepeatedAuthorization) > 0 && allowRepeatedAuthorization[0]
	for i, kv := range values {
		if i > 0 && (kv.Type < previous || (kv.Type == previous && !(allowRepeat && kv.Type == 3))) {
			return nil, fmt.Errorf("%w: key/value types must increase", ErrProtocol)
		}
		key := kv.Type
		if delta {
			key -= previous
		}
		var err error
		dst, err = appendVarint(dst, key)
		if err != nil {
			return nil, err
		}
		if kv.Type&1 == 1 {
			if len(kv.Bytes) > 65535 {
				return nil, fmt.Errorf("%w: key/value too large", ErrProtocol)
			}
			dst, err = appendVarint(dst, uint64(len(kv.Bytes)))
			if err != nil {
				return nil, err
			}
			dst = append(dst, kv.Bytes...)
		} else {
			dst, err = appendVarint(dst, kv.Integer)
			if err != nil {
				return nil, err
			}
		}
		previous = kv.Type
	}
	return dst, nil
}

func parseKeyValues(src []byte, delta bool) ([]KeyValue, error) {
	off := 0
	var previous uint64
	var out []KeyValue
	for off < len(src) {
		key, err := readVarint(src, &off)
		if err != nil {
			return nil, err
		}
		typ := key
		if delta {
			if key > ^uint64(0)-previous {
				return nil, ErrProtocol
			}
			typ = previous + key
		}
		kv := KeyValue{Type: typ}
		if typ&1 == 1 {
			n, e := readVarint(src, &off)
			if e != nil {
				return nil, e
			}
			if n > 65535 {
				return nil, fmt.Errorf("%w: key/value length exceeds 65535", ErrProtocol)
			}
			b, e := readFixed(src, &off, int(n))
			if e != nil {
				return nil, e
			}
			kv.Bytes = append([]byte(nil), b...)
		} else {
			kv.Integer, err = readVarint(src, &off)
			if err != nil {
				return nil, err
			}
		}
		if len(out) > 0 && typ < previous {
			return nil, fmt.Errorf("%w: unordered key/value type", ErrProtocol)
		}
		previous = typ
		out = append(out, kv)
	}
	return out, nil
}

// EncodeSetupOptions and DecodeSetupOptions encode the complete SETUP body.
// Unknown options are preserved by DecodeSetupOptions for extension support.
func EncodeSetupOptions(options []KeyValue) ([]byte, error) {
	return appendKeyValues(nil, options, true, true)
}
func DecodeSetupOptions(body []byte) ([]KeyValue, error) { return parseKeyValues(body, true) }

// ValidateSetupOptions checks duplicate restrictions for draft-defined setup
// options while retaining duplicate unknown options for forward compatibility.
func ValidateSetupOptions(options []KeyValue) error {
	seen := make(map[uint64]bool)
	for _, o := range options {
		if o.Type == 3 {
			if _, err := ParseAuthorizationToken(o.Bytes); err != nil {
				return err
			}
			continue
		}
		if o.Type >= 1 && o.Type <= 8 {
			if seen[o.Type] {
				return fmt.Errorf("%w: duplicate setup option %#x", ErrProtocol, o.Type)
			}
			seen[o.Type] = true
		}
	}
	return nil
}

// Property blocks use absolute Type deltas and are bounded by their containing
// message or an explicit object-properties length.
func EncodeProperties(properties []KeyValue) ([]byte, error) {
	return appendKeyValues(nil, properties, true)
}
func DecodeProperties(data []byte) ([]KeyValue, error) {
	values, err := parseKeyValues(data, true)
	if err != nil {
		return nil, err
	}
	for i := 1; i < len(values); i++ {
		if values[i].Type == values[i-1].Type {
			return nil, fmt.Errorf("%w: duplicate property", ErrProtocol)
		}
	}
	return values, nil
}

// Parameter carries an already-encoded value because parameter value formats
// differ by type. Parameters have a count boundary and ascending delta types.
type Parameter struct {
	Type  uint64
	Value []byte
}

func EncodeParameters(params []Parameter) ([]byte, error) {
	var out []byte
	var prev uint64
	for i, p := range params {
		if i > 0 && p.Type <= prev {
			return nil, fmt.Errorf("%w: parameters must be ordered and unique", ErrProtocol)
		}
		var err error
		out, err = appendVarint(out, p.Type-prev)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Value...)
		prev = p.Type
	}
	return out, nil
}

// ParameterDecoder consumes one parameter's type-specific value and returns
// the number of bytes consumed. Unknown parameters are protocol errors per draft.
type ParameterDecoder func(typeID uint64, remaining []byte) (value []byte, consumed int, err error)

// Draft22ParameterDecoder consumes a parameter using its draft-22 wire shape.
// It validates scalar and location forms and preserves length-delimited
// extension/filter payloads byte-for-byte; semantic filter policy remains the
// request handler's responsibility.
func Draft22ParameterDecoder(typeID uint64, src []byte) ([]byte, int, error) {
	switch typeID {
	case 0x02, 0x04, 0x06, 0x08, 0x0a, 0x32: // vi64
		off := 0
		_, err := readVarint(src, &off)
		return append([]byte(nil), src[:off]...), off, err
	case 0x03, 0x23, 0x25, 0x26, 0x27, 0x28, 0x29: // length-prefixed token/fill/filter
		off := 0
		n, err := readVarint(src, &off)
		if err != nil {
			return nil, 0, err
		}
		if n > uint64(len(src)-off) {
			return nil, 0, ErrTruncated
		}
		end := off + int(n)
		if typeID == 0x03 {
			if _, err = ParseAuthorizationToken(src[off:end]); err != nil {
				return nil, 0, err
			}
		}
		return append([]byte(nil), src[:end]...), end, nil
	case 0x09: // Location
		off := 0
		if _, err := readLocation(src, &off); err != nil {
			return nil, 0, err
		}
		return append([]byte(nil), src[:off]...), off, nil
	case 0x10, 0x20, 0x22, 0x35: // uint8
		if len(src) < 1 {
			return nil, 0, ErrTruncated
		}
		if (typeID == 0x10 || typeID == 0x35) && src[0] > 1 {
			return nil, 0, ErrProtocol
		}
		if typeID == 0x22 && (src[0] < 1 || src[0] > 2) {
			return nil, 0, ErrProtocol
		}
		return []byte{src[0]}, 1, nil
	case 0x21: // LOCATION_FILTER
		off := 0
		form, err := readVarint(src, &off)
		if err != nil {
			return nil, 0, err
		}
		fields := 0
		switch form {
		case 0, 5:
			fields = 0
		case 1:
			fields = 1
		case 2:
			fields = 2
		case 3:
			fields = 3
		case 4:
			fields = 4
		default:
			return nil, 0, ErrProtocol
		}
		for i := 0; i < fields; i++ {
			if _, err = readVarint(src, &off); err != nil {
				return nil, 0, err
			}
		}
		return append([]byte(nil), src[:off]...), off, nil
	case 0x34: // TRACK_NAMESPACE_PREFIX
		off := 0
		if _, err := readNamespace(src, &off); err != nil {
			return nil, 0, err
		}
		return append([]byte(nil), src[:off]...), off, nil
	default:
		return nil, 0, fmt.Errorf("%w: unknown draft-22 parameter %#x", ErrProtocol, typeID)
	}
}

func EncodeVarintParameter(typeID, value uint64) (Parameter, error) {
	b, err := appendVarint(nil, value)
	return Parameter{Type: typeID, Value: b}, err
}
func EncodeByteParameter(typeID uint64, value uint8) (Parameter, error) {
	if typeID == 0x10 && value > 1 || typeID == 0x22 && (value < 1 || value > 2) || typeID == 0x35 && value > 1 {
		return Parameter{}, ErrProtocol
	}
	return Parameter{Type: typeID, Value: []byte{value}}, nil
}
func EncodeLocationParameter(typeID uint64, value Location) (Parameter, error) {
	b, err := value.appendTo(nil)
	return Parameter{Type: typeID, Value: b}, err
}
func EncodeLengthPrefixedParameter(typeID uint64, value []byte) (Parameter, error) {
	b, err := appendLengthPrefixed(nil, value)
	return Parameter{Type: typeID, Value: b}, err
}

func DecodeParameters(data []byte, count uint64, decoder ParameterDecoder) ([]Parameter, error) {
	if count > uint64(len(data))+1 || count > uint64(maxInt) {
		return nil, ErrTruncated
	}
	off := 0
	prev := uint64(0)
	out := make([]Parameter, 0, int(count))
	for i := uint64(0); i < count; i++ {
		delta, err := readVarint(data, &off)
		if err != nil {
			return nil, err
		}
		if delta > ^uint64(0)-prev {
			return nil, ErrProtocol
		}
		typ := prev + delta
		if i > 0 && typ <= prev {
			return nil, ErrProtocol
		}
		if decoder == nil {
			return nil, fmt.Errorf("%w: no decoder for parameter %#x", ErrProtocol, typ)
		}
		v, n, err := decoder(typ, data[off:])
		if err != nil {
			return nil, err
		}
		if n < 0 || n > len(data)-off {
			return nil, ErrMalformed
		}
		out = append(out, Parameter{Type: typ, Value: append([]byte(nil), v...)})
		off += n
		prev = typ
	}
	if off != len(data) {
		return nil, fmt.Errorf("%w: trailing parameter bytes", ErrProtocol)
	}
	return out, nil
}

// DecodeSetupMessage verifies the message envelope and setup option body.
func DecodeSetupMessage(m Message) ([]KeyValue, error) {
	if m.Type != MsgSetup {
		return nil, fmt.Errorf("%w: expected SETUP", ErrProtocol)
	}
	options, err := DecodeSetupOptions(m.Body)
	if err != nil {
		return nil, err
	}
	if err = ValidateSetupOptions(options); err != nil {
		return nil, err
	}
	return options, nil
}

// EncodeSetupMessage constructs a SETUP control message.
func EncodeSetupMessage(options []KeyValue) (Message, error) {
	if err := ValidateSetupOptions(options); err != nil {
		return Message{}, err
	}
	body, err := EncodeSetupOptions(options)
	return Message{Type: MsgSetup, Body: body}, err
}
