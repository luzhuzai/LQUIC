package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

var ErrInvalidRetryIntegrity = errors.New("wire: invalid Retry integrity tag")

// ParseUnsupportedVersionHeader extracts the version and connection IDs from
// an invariant long header even when the version-specific packet format is
// unknown. It intentionally does not interpret packet type or payload.
func ParseUnsupportedVersionHeader(packet []byte) (Header, bool) {
	var h Header
	if len(packet) < 7 || packet[0]&0x80 == 0 {
		return h, false
	}
	h.FirstByte = packet[0]
	h.Form = LongHeader
	h.Version = Version(binary.BigEndian.Uint32(packet[1:5]))
	if h.Version == VersionNegotiation || h.Version == Version1 || h.Version == Version2 {
		return Header{}, false
	}
	off := 5
	var err error
	if h.DestConnID, err = parseCID(packet, &off); err != nil {
		return Header{}, false
	}
	if h.SrcConnID, err = parseCID(packet, &off); err != nil {
		return Header{}, false
	}
	return h, true
}

// EncodeVersionNegotiation builds a Version Negotiation packet that echoes
// the connection IDs from the triggering client packet.
func EncodeVersionNegotiation(destCID, srcCID []byte, versions []Version) ([]byte, error) {
	return EncodeHeader(Header{Form: LongHeader, Type: PacketVersionNegotiation,
		Version: VersionNegotiation, DestConnID: destCID, SrcConnID: srcCID,
		VersionList: versions})
}

// EncodeRetry builds a Retry packet and computes its integrity tag using the
// original destination connection ID from the client's first Initial.
func EncodeRetry(version Version, destCID, srcCID, token, originalDestCID []byte) ([]byte, error) {
	if len(token) == 0 {
		return nil, fmt.Errorf("wire: Retry token must not be empty")
	}
	if equalBytes(originalDestCID, srcCID) {
		return nil, fmt.Errorf("wire: Retry source CID must differ from original destination CID")
	}
	if len(originalDestCID) > MaxConnectionIDLen {
		return nil, ErrValueRange
	}
	packet, err := EncodeHeader(Header{Form: LongHeader, Type: PacketRetry, Version: version,
		DestConnID: destCID, SrcConnID: srcCID, Token: token})
	if err != nil {
		return nil, err
	}
	packet = packet[:len(packet)-16]
	tag, err := retryTag(version, originalDestCID, packet)
	if err != nil {
		return nil, err
	}
	return append(packet, tag[:]...), nil
}

// ValidateRetryIntegrity verifies the integrity tag on a complete Retry
// packet against the client's original destination connection ID.
func ValidateRetryIntegrity(packet []byte, originalDestCID []byte) error {
	h, _, err := ParseHeader(packet, 0)
	if err != nil {
		return err
	}
	if h.Form != LongHeader || h.Type != PacketRetry {
		return fmt.Errorf("wire: packet is not a Retry packet")
	}
	if len(h.Token) == 0 {
		return fmt.Errorf("wire: Retry token must not be empty")
	}
	if len(packet) < 16 || len(originalDestCID) > MaxConnectionIDLen || equalBytes(h.SrcConnID, originalDestCID) {
		return ErrInvalidRetryIntegrity
	}
	expected, err := retryTag(h.Version, originalDestCID, packet[:len(packet)-16])
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(expected[:], packet[len(packet)-16:]) != 1 {
		return ErrInvalidRetryIntegrity
	}
	return nil
}

func retryTag(version Version, originalDestCID, retryWithoutTag []byte) ([16]byte, error) {
	var tag [16]byte
	var key, nonce []byte
	switch version {
	case Version1:
		key = []byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
		nonce = []byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}
	case Version2:
		key = []byte{0x8f, 0xb4, 0xb0, 0x1b, 0x56, 0xac, 0x48, 0xe2, 0x60, 0xfb, 0xcb, 0xce, 0xad, 0x7c, 0xcc, 0x92}
		nonce = []byte{0xd8, 0x69, 0x69, 0xbc, 0x2d, 0x7c, 0x6d, 0x99, 0x90, 0xef, 0xb0, 0x4a}
	default:
		return tag, fmt.Errorf("wire: Retry integrity unsupported for version 0x%08x", uint32(version))
	}
	if len(originalDestCID) > MaxConnectionIDLen || len(retryWithoutTag) == 0 {
		return tag, ErrValueRange
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return tag, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return tag, err
	}
	pseudo := make([]byte, 1, 1+len(originalDestCID)+len(retryWithoutTag))
	pseudo[0] = byte(len(originalDestCID))
	pseudo = append(pseudo, originalDestCID...)
	pseudo = append(pseudo, retryWithoutTag...)
	sealed := aead.Seal(nil, nonce, nil, pseudo)
	copy(tag[:], sealed)
	return tag, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}
