package transport

import (
	"errors"
	"fmt"
	"slices"
	"sort"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

const (
	parameterInitialMaxPathID           uint64 = 0x3e
	parameterOriginalDestinationCID     uint64 = 0x00
	parameterMaxIdleTimeout             uint64 = 0x01
	parameterStatelessResetToken        uint64 = 0x02
	parameterMaxUDPPayloadSize          uint64 = 0x03
	parameterInitialMaxData             uint64 = 0x04
	parameterInitialMaxStreamBidiLocal  uint64 = 0x05
	parameterInitialMaxStreamBidiRemote uint64 = 0x06
	parameterInitialMaxStreamUni        uint64 = 0x07
	parameterInitialMaxStreamsBidi      uint64 = 0x08
	parameterInitialMaxStreamsUni       uint64 = 0x09
	parameterAckDelayExponent           uint64 = 0x0a
	parameterMaxAckDelay                uint64 = 0x0b
	parameterDisableActiveMigration     uint64 = 0x0c
	parameterPreferredAddress           uint64 = 0x0d
	parameterActiveCIDLimit             uint64 = 0x0e
	parameterInitialSourceCID           uint64 = 0x0f
	parameterRetrySourceCID             uint64 = 0x10
	parameterVersionInformation         uint64 = 0x11
	parameterResetStreamAt              uint64 = 0x1d
	parameterMaxDatagramFrameSize       uint64 = 0x20
)

var ErrTransportParameter = errors.New("quic transport: invalid transport parameter")

// TransportParameters contains the standardized QUIC v1 transport parameters
// that affect transport behavior. Durations use milliseconds on the wire for
// max_idle_timeout and max_ack_delay.
type TransportParameters struct {
	InitialMaxPathID               uint64
	HasInitialMaxPathID            bool
	VersionInformation             *VersionInformation
	OriginalDestinationCID         []byte
	InitialSourceCID               []byte
	RetrySourceCID                 []byte
	StatelessResetToken            []byte
	HasOriginalDestinationCID      bool
	HasInitialSourceCID            bool
	HasRetrySourceCID              bool
	HasStatelessResetToken         bool
	HasPreferredAddress            bool
	MaxIdleTimeout                 uint64
	MaxUDPPayloadSize              uint64
	InitialMaxData                 uint64
	InitialMaxStreamDataBidiLocal  uint64
	InitialMaxStreamDataBidiRemote uint64
	InitialMaxStreamDataUni        uint64
	InitialMaxStreamsBidi          uint64
	InitialMaxStreamsUni           uint64
	AckDelayExponent               uint64
	MaxAckDelay                    uint64
	DisableActiveMigration         bool
	ResetStreamAt                  bool
	PreferredAddress               []byte
	ActiveConnectionIDLimit        uint64
	MaxDatagramFrameSize           uint64
	Unknown                        map[uint64][]byte
}

// ParameterSender is the endpoint role that sent the encoded parameters.
type ParameterSender uint8

const (
	ClientParameters ParameterSender = iota
	ServerParameters
)

// EncodeTransportParameters encodes parameters as the QUIC TLS extension body.
func EncodeTransportParameters(p TransportParameters, sender ParameterSender) ([]byte, error) {
	if err := validateParameters(p, sender, false); err != nil {
		return nil, err
	}
	var out []byte
	appendRaw := func(id uint64, value []byte) error {
		var err error
		out, err = wire.AppendVarInt(out, id)
		if err != nil {
			return err
		}
		out, err = wire.AppendVarInt(out, uint64(len(value)))
		if err != nil {
			return err
		}
		out = append(out, value...)
		return nil
	}
	appendInt := func(id, value uint64) error {
		v, err := wire.AppendVarInt(nil, value)
		if err != nil {
			return err
		}
		return appendRaw(id, v)
	}
	for _, item := range []struct{ id, value uint64 }{
		{parameterMaxIdleTimeout, p.MaxIdleTimeout},
		{parameterMaxUDPPayloadSize, defaultValue(p.MaxUDPPayloadSize, 65527)},
		{parameterInitialMaxData, p.InitialMaxData},
		{parameterInitialMaxStreamBidiLocal, p.InitialMaxStreamDataBidiLocal},
		{parameterInitialMaxStreamBidiRemote, p.InitialMaxStreamDataBidiRemote},
		{parameterInitialMaxStreamUni, p.InitialMaxStreamDataUni},
		{parameterInitialMaxStreamsBidi, p.InitialMaxStreamsBidi},
		{parameterInitialMaxStreamsUni, p.InitialMaxStreamsUni},
		{parameterAckDelayExponent, p.AckDelayExponent},
		{parameterMaxAckDelay, p.MaxAckDelay},
		{parameterActiveCIDLimit, defaultValue(p.ActiveConnectionIDLimit, 2)},
		{parameterMaxDatagramFrameSize, p.MaxDatagramFrameSize},
	} {
		// Zero-valued optional limits are still meaningful. Only omit the
		// extension-defined defaults where their absence has the same meaning.
		if (item.id == parameterMaxIdleTimeout || item.id == parameterInitialMaxData ||
			item.id == parameterInitialMaxStreamBidiLocal || item.id == parameterInitialMaxStreamBidiRemote ||
			item.id == parameterInitialMaxStreamUni || item.id == parameterInitialMaxStreamsBidi ||
			item.id == parameterInitialMaxStreamsUni || item.id == parameterMaxDatagramFrameSize) && item.value == 0 {
			continue
		}
		if err := appendInt(item.id, item.value); err != nil {
			return nil, err
		}
	}
	if p.HasOriginalDestinationCID || len(p.OriginalDestinationCID) != 0 {
		if err := appendRaw(parameterOriginalDestinationCID, p.OriginalDestinationCID); err != nil {
			return nil, err
		}
	}
	if err := appendRaw(parameterInitialSourceCID, p.InitialSourceCID); err != nil {
		return nil, err
	}
	if p.HasRetrySourceCID || len(p.RetrySourceCID) != 0 {
		if err := appendRaw(parameterRetrySourceCID, p.RetrySourceCID); err != nil {
			return nil, err
		}
	}
	if p.HasStatelessResetToken || len(p.StatelessResetToken) != 0 {
		if err := appendRaw(parameterStatelessResetToken, p.StatelessResetToken); err != nil {
			return nil, err
		}
	}
	if p.HasInitialMaxPathID {
		if err := appendInt(parameterInitialMaxPathID, p.InitialMaxPathID); err != nil {
			return nil, err
		}
	}
	if p.ResetStreamAt {
		if err := appendRaw(parameterResetStreamAt, nil); err != nil {
			return nil, err
		}
	}
	if p.DisableActiveMigration {
		if err := appendRaw(parameterDisableActiveMigration, nil); err != nil {
			return nil, err
		}
	}
	if p.HasPreferredAddress || len(p.PreferredAddress) != 0 {
		if err := appendRaw(parameterPreferredAddress, p.PreferredAddress); err != nil {
			return nil, err
		}
	}
	if p.VersionInformation != nil {
		if err := appendRaw(parameterVersionInformation, p.VersionInformation.encode()); err != nil {
			return nil, err
		}
	}
	unknownIDs := make([]uint64, 0, len(p.Unknown))
	for id := range p.Unknown {
		unknownIDs = append(unknownIDs, id)
	}
	sort.Slice(unknownIDs, func(i, j int) bool { return unknownIDs[i] < unknownIDs[j] })
	for _, id := range unknownIDs {
		value := p.Unknown[id]
		if id <= parameterVersionInformation || id == parameterInitialMaxPathID || id == parameterResetStreamAt || id == parameterMaxDatagramFrameSize {
			return nil, fmt.Errorf("%w: unknown parameter uses a registered ID %#x", ErrTransportParameter, id)
		}
		if err := appendRaw(id, value); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// ParseTransportParameters decodes and validates an extension body. Unknown
// parameters are retained for round-tripping and are otherwise ignored.
func ParseTransportParameters(data []byte, sender ParameterSender) (TransportParameters, error) {
	p := TransportParameters{Unknown: make(map[uint64][]byte)}
	seen := make(map[uint64]struct{})
	for len(data) != 0 {
		id, n, err := wire.ParseVarInt(data)
		if err != nil {
			return p, fmt.Errorf("%w: parameter ID: %v", ErrTransportParameter, err)
		}
		data = data[n:]
		ln, n, err := wire.ParseVarInt(data)
		if err != nil {
			return p, fmt.Errorf("%w: parameter length: %v", ErrTransportParameter, err)
		}
		data = data[n:]
		if _, ok := seen[id]; ok {
			return p, fmt.Errorf("%w: duplicate parameter %#x", ErrTransportParameter, id)
		}
		seen[id] = struct{}{}
		if ln > uint64(len(data)) {
			return p, fmt.Errorf("%w: truncated parameter %#x", ErrTransportParameter, id)
		}
		value := append([]byte(nil), data[:int(ln)]...)
		data = data[int(ln):]
		switch id {
		case parameterVersionInformation:
			p.VersionInformation, err = parseVersionInformation(value)
			if err != nil {
				return p, err
			}
		case parameterOriginalDestinationCID:
			p.OriginalDestinationCID, p.HasOriginalDestinationCID = value, true
		case parameterInitialSourceCID:
			p.InitialSourceCID, p.HasInitialSourceCID = value, true
		case parameterRetrySourceCID:
			p.RetrySourceCID, p.HasRetrySourceCID = value, true
		case parameterStatelessResetToken:
			p.StatelessResetToken, p.HasStatelessResetToken = value, true
		case parameterResetStreamAt:
			if len(value) != 0 {
				return p, fmt.Errorf("%w: reset_stream_at must be empty", ErrTransportParameter)
			}
			p.ResetStreamAt = true
		case parameterDisableActiveMigration:
			if len(value) != 0 {
				return p, fmt.Errorf("%w: disable_active_migration must be empty", ErrTransportParameter)
			}
			p.DisableActiveMigration = true
		case parameterPreferredAddress:
			p.PreferredAddress, p.HasPreferredAddress = value, true
		case parameterMaxIdleTimeout, parameterMaxUDPPayloadSize, parameterInitialMaxData,
			parameterInitialMaxStreamBidiLocal, parameterInitialMaxStreamBidiRemote,
			parameterInitialMaxStreamUni, parameterInitialMaxStreamsBidi,
			parameterInitialMaxStreamsUni, parameterAckDelayExponent,
			parameterMaxAckDelay, parameterActiveCIDLimit, parameterInitialMaxPathID, parameterMaxDatagramFrameSize:
			v, err := parseIntegerParameter(value)
			if err != nil {
				return p, fmt.Errorf("%w: parameter %#x: %v", ErrTransportParameter, id, err)
			}
			switch id {
			case parameterMaxIdleTimeout:
				p.MaxIdleTimeout = v
			case parameterMaxUDPPayloadSize:
				p.MaxUDPPayloadSize = v
			case parameterInitialMaxData:
				p.InitialMaxData = v
			case parameterInitialMaxStreamBidiLocal:
				p.InitialMaxStreamDataBidiLocal = v
			case parameterInitialMaxStreamBidiRemote:
				p.InitialMaxStreamDataBidiRemote = v
			case parameterInitialMaxStreamUni:
				p.InitialMaxStreamDataUni = v
			case parameterInitialMaxStreamsBidi:
				p.InitialMaxStreamsBidi = v
			case parameterInitialMaxStreamsUni:
				p.InitialMaxStreamsUni = v
			case parameterAckDelayExponent:
				p.AckDelayExponent = v
			case parameterMaxAckDelay:
				p.MaxAckDelay = v
			case parameterActiveCIDLimit:
				p.ActiveConnectionIDLimit = v
			case parameterInitialMaxPathID:
				p.InitialMaxPathID, p.HasInitialMaxPathID = v, true
			case parameterMaxDatagramFrameSize:
				p.MaxDatagramFrameSize = v
			}
		default:
			p.Unknown[id] = value
		}
	}
	if _, ok := seen[parameterMaxUDPPayloadSize]; !ok {
		p.MaxUDPPayloadSize = 65527
	}
	if _, ok := seen[parameterAckDelayExponent]; !ok {
		p.AckDelayExponent = 3
	}
	if _, ok := seen[parameterMaxAckDelay]; !ok {
		p.MaxAckDelay = 25
	}
	if _, ok := seen[parameterActiveCIDLimit]; !ok {
		p.ActiveConnectionIDLimit = 2
	}
	if err := validateParameters(p, sender, true); err != nil {
		return p, err
	}
	return p, nil
}

func parseIntegerParameter(data []byte) (uint64, error) {
	v, n, err := wire.ParseVarInt(data)
	if err != nil {
		return 0, err
	}
	if n != len(data) {
		return 0, errors.New("integer parameter has trailing bytes")
	}
	return v, nil
}

func validateParameters(p TransportParameters, sender ParameterSender, parsed bool) error {
	bad := func(s string) error { return fmt.Errorf("%w: %s", ErrTransportParameter, s) }
	if p.VersionInformation != nil {
		if err := p.VersionInformation.validate(sender); err != nil {
			return err
		}
	}
	if p.HasInitialMaxPathID && p.InitialMaxPathID > 0xffffffff {
		return bad("initial_max_path_id exceeds 32 bits")
	}
	if sender > ServerParameters {
		return bad("invalid sender role")
	}
	if len(p.OriginalDestinationCID) > 20 || len(p.InitialSourceCID) > 20 || len(p.RetrySourceCID) > 20 {
		return bad("connection ID exceeds 20 bytes")
	}
	if sender == ClientParameters {
		if p.HasOriginalDestinationCID || len(p.OriginalDestinationCID) != 0 || p.HasRetrySourceCID || len(p.RetrySourceCID) != 0 || p.HasStatelessResetToken || len(p.StatelessResetToken) != 0 || p.HasPreferredAddress || len(p.PreferredAddress) != 0 {
			return bad("server-only parameter sent by client")
		}
	}
	if sender == ServerParameters && !p.HasOriginalDestinationCID && len(p.OriginalDestinationCID) == 0 {
		return bad("original_destination_connection_id is required")
	}
	if (p.HasStatelessResetToken || len(p.StatelessResetToken) != 0) && len(p.StatelessResetToken) != 16 {
		return bad("stateless reset token must be 16 bytes")
	}
	if (parsed && p.MaxUDPPayloadSize < 1200) || (!parsed && p.MaxUDPPayloadSize != 0 && p.MaxUDPPayloadSize < 1200) || p.MaxUDPPayloadSize > 65527 {
		return bad("max_udp_payload_size outside 1200..65527")
	}
	if p.AckDelayExponent > 20 {
		return bad("ack_delay_exponent exceeds 20")
	}
	if p.MaxAckDelay >= 1<<14 {
		return bad("max_ack_delay must be less than 2^14 milliseconds")
	}
	if (parsed && p.ActiveConnectionIDLimit < 2) || (!parsed && p.ActiveConnectionIDLimit != 0 && p.ActiveConnectionIDLimit < 2) {
		return bad("active_connection_id_limit is less than 2")
	}
	if p.InitialMaxStreamsBidi > 1<<60 || p.InitialMaxStreamsUni > 1<<60 {
		return bad("initial_max_streams exceeds 2^60")
	}
	if parsed && !p.HasInitialSourceCID {
		return bad("initial_source_connection_id is required")
	}
	if p.HasPreferredAddress || len(p.PreferredAddress) != 0 {
		if len(p.InitialSourceCID) == 0 || !validPreferredAddress(p.PreferredAddress) {
			return bad("malformed preferred_address or empty initial source CID")
		}
	}
	return nil
}

func validPreferredAddress(v []byte) bool {
	if len(v) < 41 {
		return false
	}
	cidLen := int(v[24])
	return cidLen >= 1 && cidLen <= 20 && len(v) == 25+cidLen+16
}

func defaultValue(v, fallback uint64) uint64 {
	if v == 0 {
		return fallback
	}
	return v
}

// EncodeConnectionIDParameter is provided for callers assembling extension
// values without exposing the internal parameter IDs.
func EncodeConnectionIDParameter(id uint64, cid []byte) ([]byte, error) {
	if len(cid) > 20 {
		return nil, ErrTransportParameter
	}
	b, err := wire.AppendVarInt(nil, id)
	if err != nil {
		return nil, err
	}
	b, err = wire.AppendVarInt(b, uint64(len(cid)))
	return append(b, cid...), err
}

// Public snapshots must not alias authenticated peer state.
func cloneTransportParameters(p TransportParameters) TransportParameters {
	p.OriginalDestinationCID = slices.Clone(p.OriginalDestinationCID)
	p.InitialSourceCID = slices.Clone(p.InitialSourceCID)
	p.RetrySourceCID = slices.Clone(p.RetrySourceCID)
	p.StatelessResetToken = slices.Clone(p.StatelessResetToken)
	p.PreferredAddress = slices.Clone(p.PreferredAddress)
	if p.VersionInformation != nil {
		v := *p.VersionInformation
		v.Available = slices.Clone(v.Available)
		p.VersionInformation = &v
	}
	if p.Unknown != nil {
		unknown := make(map[uint64][]byte, len(p.Unknown))
		for k, b := range p.Unknown {
			unknown[k] = slices.Clone(b)
		}
		p.Unknown = unknown
	}
	return p
}
