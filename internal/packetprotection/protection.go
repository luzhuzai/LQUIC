// Package packetprotection implements the packet protection primitives required
// by QUIC v1 (RFC 9001) and QUIC v2 (RFC 9369). It deliberately does not parse or encode QUIC packets;
// callers provide the packet number, associated data, and header offsets.
package packetprotection

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"math"
	"sync"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
)

// Level identifies a QUIC encryption level. It is useful to the TLS adapter
// and transport when keeping keys separated by encryption level / PN space.
type Level uint8

const (
	Initial Level = iota
	Handshake
	ZeroRTT
	OneRTT
)

// Suite is a TLS cipher suite identifier usable for QUIC packet protection.
type Suite uint16

// Version identifies a QUIC wire version for version-specific key derivation.
// Only the standardized QUIC v1 and v2 versions are supported here.
type Version uint32

const (
	TLSAES128GCM_SHA256       Suite = 0x1301
	TLSAES256GCM_SHA384       Suite = 0x1302
	TLSChaCha20Poly1305SHA256 Suite = 0x1303
)

const (
	Version1 Version = 0x00000001
	Version2 Version = 0x6b3343cf
)

var (
	errInvalidKey       = errors.New("packetprotection: invalid key material")
	errInvalidPacket    = errors.New("packetprotection: invalid packet or packet number")
	errUnsupportedSuite = errors.New("packetprotection: unsupported TLS cipher suite")
)

var initialSaltV1 = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
var initialSaltV2 = []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}

// Keys contains a QUIC packet protection key, IV and header protection key.
// It is immutable after construction and safe for concurrent Seal/Open calls.
// A connection should still serialize key updates with packet processing.
type Keys struct {
	version Version
	suite   Suite
	secret  []byte
	key     []byte
	iv      []byte
	hpKey   []byte
	aead    cipher.AEAD
	hpBlock cipher.Block
}

// InitialSecrets derives the client and server Initial packet protection keys
// from the connection's actual Destination Connection ID, as required by
// RFC 9001 section 5.2. Returned values are ordered client, server.
func InitialSecrets(dcid []byte) (client, server *Keys, err error) {
	return InitialSecretsForVersion(dcid, Version1)
}

// InitialSecretsForVersion derives client and server Initial keys using the
// Initial salt specified for version. Returned values are ordered client,
// server. In particular, callers must pass the actual client-chosen Initial
// Destination Connection ID, including after a Retry.
func InitialSecretsForVersion(dcid []byte, version Version) (client, server *Keys, err error) {
	if len(dcid) > 20 {
		return nil, nil, fmt.Errorf("%w: destination connection ID length %d", errInvalidKey, len(dcid))
	}
	var salt []byte
	switch version {
	case Version1:
		salt = initialSaltV1
	case Version2:
		salt = initialSaltV2
	default:
		return nil, nil, fmt.Errorf("%w: unsupported QUIC version 0x%08x", errInvalidKey, uint32(version))
	}
	initialSecret := hkdfExtract(sha256.New, salt, dcid)
	clientSecret, err := expandLabel(sha256.New, initialSecret, "client in", nil, sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	serverSecret, err := expandLabel(sha256.New, initialSecret, "server in", nil, sha256.Size)
	if err != nil {
		return nil, nil, err
	}
	client, err = KeysFromTrafficSecretForVersion(clientSecret, TLSAES128GCM_SHA256, version)
	if err != nil {
		return nil, nil, err
	}
	server, err = KeysFromTrafficSecretForVersion(serverSecret, TLSAES128GCM_SHA256, version)
	if err != nil {
		return nil, nil, err
	}
	return client, server, nil
}

// KeysFromTrafficSecret derives the QUIC packet key, IV and header protection
// key from a TLS traffic secret using the RFC 9001 labels.
func KeysFromTrafficSecret(secret []byte, suite Suite) (*Keys, error) {
	return KeysFromTrafficSecretForVersion(secret, suite, Version1)
}

// KeysFromTrafficSecretForVersion derives packet protection keys from a TLS
// traffic secret using the version-specific labels required by RFC 9001 or
// RFC 9369. This applies to Handshake, 0-RTT, and 1-RTT traffic secrets.
func KeysFromTrafficSecretForVersion(secret []byte, suite Suite, version Version) (*Keys, error) {
	hashFn, keyLen, err := suiteParameters(suite)
	if err != nil {
		return nil, err
	}
	if len(secret) != hashFn().Size() {
		return nil, fmt.Errorf("%w: traffic secret length %d, want %d", errInvalidKey, len(secret), hashFn().Size())
	}
	keyLabel, ivLabel, hpLabel, _, err := labelsForVersion(version)
	if err != nil {
		return nil, err
	}
	key, err := expandLabel(hashFn, secret, keyLabel, nil, keyLen)
	if err != nil {
		return nil, err
	}
	iv, err := expandLabel(hashFn, secret, ivLabel, nil, 12)
	if err != nil {
		return nil, err
	}
	hpKey, err := expandLabel(hashFn, secret, hpLabel, nil, keyLen)
	if err != nil {
		return nil, err
	}
	return newKeys(secret, key, iv, hpKey, suite, version)
}

func newKeys(secret, key, iv, hpKey []byte, suite Suite, version Version) (*Keys, error) {
	if _, _, _, _, err := labelsForVersion(version); err != nil {
		return nil, err
	}
	_, keyLen, err := suiteParameters(suite)
	if err != nil {
		return nil, err
	}
	if len(key) != keyLen || len(iv) != 12 || len(hpKey) != keyLen {
		return nil, errInvalidKey
	}
	k := &Keys{version: version, suite: suite, secret: clone(secret), key: clone(key), iv: clone(iv), hpKey: clone(hpKey)}
	switch suite {
	case TLSAES128GCM_SHA256, TLSAES256GCM_SHA384:
		block, e := aes.NewCipher(k.key)
		if e != nil {
			return nil, e
		}
		k.aead, e = cipher.NewGCM(block)
		if e != nil {
			return nil, e
		}
		k.hpBlock, e = aes.NewCipher(k.hpKey)
		if e != nil {
			return nil, e
		}
	case TLSChaCha20Poly1305SHA256:
		a, e := chacha20poly1305.New(k.key)
		if e != nil {
			return nil, e
		}
		k.aead = a
	default:
		return nil, errUnsupportedSuite
	}
	return k, nil
}

// The cipher interfaces can cause a fresh nonce and AES output block to
// escape to the heap on every packet. Give each operation exclusive scratch
// space. Never share mutable bytes via Keys or retain them after use.
var packetBlocks = sync.Pool{New: func() any { return new([aes.BlockSize]byte) }}

func releasePacketBlock(b *[aes.BlockSize]byte) {
	clear(b[:])
	packetBlocks.Put(b)
}

// Seal encrypts payload using the packet number derived nonce and aad as
// associated data. QUIC packet numbers are limited to 62 bits.
func (k *Keys) Seal(packetNumber uint64, aad, payload []byte) ([]byte, error) {
	return k.SealOnPath(0, packetNumber, aad, payload)
}

func (k *Keys) SealOnPath(pathID uint32, packetNumber uint64, aad, payload []byte) ([]byte, error) {
	return k.SealOnPathInto(nil, pathID, packetNumber, aad, payload)
}

// SealOnPathInto appends the result to dst using the AEAD overlap rules.
func (k *Keys) SealOnPathInto(dst []byte, pathID uint32, packetNumber uint64, aad, payload []byte) ([]byte, error) {
	if k == nil || k.aead == nil || packetNumber >= uint64(1)<<62 {
		return nil, errInvalidPacket
	}
	block := packetBlocks.Get().(*[aes.BlockSize]byte)
	nonce := k.pathNonce(block[:], pathID, packetNumber)
	out := k.aead.Seal(dst, nonce, payload, aad)
	releasePacketBlock(block)
	return out, nil
}

// Open authenticates and decrypts payload using the packet number derived
// nonce and aad. Authentication failures are returned as AEAD errors.
func (k *Keys) Open(packetNumber uint64, aad, payload []byte) ([]byte, error) {
	return k.OpenOnPath(0, packetNumber, aad, payload)
}

func (k *Keys) OpenOnPath(pathID uint32, packetNumber uint64, aad, payload []byte) ([]byte, error) {
	return k.OpenOnPathInto(nil, pathID, packetNumber, aad, payload)
}

// OpenOnPathInto appends the result to dst using the AEAD overlap rules.
func (k *Keys) OpenOnPathInto(dst []byte, pathID uint32, packetNumber uint64, aad, payload []byte) ([]byte, error) {
	if k == nil || k.aead == nil || packetNumber >= uint64(1)<<62 {
		return nil, errInvalidPacket
	}
	block := packetBlocks.Get().(*[aes.BlockSize]byte)
	nonce := k.pathNonce(block[:], pathID, packetNumber)
	out, err := k.aead.Open(dst, nonce, payload, aad)
	releasePacketBlock(block)
	return out, err
}

// Multipath draft-21 section 2.4. Each path can start at packet zero.
// Path zero is bit-for-bit compatible with RFC 9001 section 5.3.
func (k *Keys) pathNonce(dst []byte, pathID uint32, packetNumber uint64) []byte {
	n := dst[:len(k.iv)]
	copy(n, k.iv)
	binary.BigEndian.PutUint32(n, binary.BigEndian.Uint32(n)^pathID)
	var pn [8]byte
	binary.BigEndian.PutUint64(pn[:], packetNumber)
	for i := range pn {
		n[len(n)-len(pn)+i] ^= pn[i]
	}
	return n
}

// ProtectHeader applies QUIC header protection in place to packet, which must
// contain an unprotected header and ciphertext. pnOffset points to the first
// packet number byte. longHeader selects the first-byte mask (0x0f vs 0x1f).
func (k *Keys) ProtectHeader(packet []byte, pnOffset int, longHeader bool) error {
	if k == nil || pnOffset < 1 || pnOffset+4+16 > len(packet) {
		return errInvalidPacket
	}
	pnLen := int(packet[0]&0x03) + 1
	if pnOffset+pnLen > len(packet) {
		return errInvalidPacket
	}
	mask, err := k.headerMask(packet[pnOffset+4 : pnOffset+20])
	if err != nil {
		return err
	}
	if longHeader {
		packet[0] ^= mask[0] & 0x0f
	} else {
		packet[0] ^= mask[0] & 0x1f
	}
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[i+1]
	}
	return nil
}

// UnprotectHeader removes header protection in place. It returns the packet
// number length and truncated packet number; the caller then reconstructs the
// full packet number using ReconstructPacketNumber.
func (k *Keys) UnprotectHeader(packet []byte, pnOffset int, longHeader bool) (pnLen int, truncatedPN uint64, err error) {
	if k == nil || pnOffset < 1 || pnOffset+4+16 > len(packet) {
		return 0, 0, errInvalidPacket
	}
	mask, err := k.headerMask(packet[pnOffset+4 : pnOffset+20])
	if err != nil {
		return 0, 0, err
	}
	if longHeader {
		packet[0] ^= mask[0] & 0x0f
	} else {
		packet[0] ^= mask[0] & 0x1f
	}
	pnLen = int(packet[0]&0x03) + 1
	if pnOffset+pnLen > len(packet) {
		return 0, 0, errInvalidPacket
	}
	for i := 0; i < pnLen; i++ {
		packet[pnOffset+i] ^= mask[i+1]
	}
	for i := 0; i < pnLen; i++ {
		truncatedPN = (truncatedPN << 8) | uint64(packet[pnOffset+i])
	}
	return pnLen, truncatedPN, nil
}

func (k *Keys) headerMask(sample []byte) ([5]byte, error) {
	var mask [5]byte
	if len(sample) != 16 {
		return mask, errInvalidPacket
	}
	if k.hpBlock != nil {
		out := packetBlocks.Get().(*[aes.BlockSize]byte)
		k.hpBlock.Encrypt(out[:], sample)
		copy(mask[:], out[:5])
		releasePacketBlock(out)
		return mask, nil
	}
	if k.suite == TLSChaCha20Poly1305SHA256 {
		counter := binary.LittleEndian.Uint32(sample[:4])
		c, err := chacha20.NewUnauthenticatedCipher(k.hpKey, sample[4:])
		if err != nil {
			return mask, err
		}
		c.SetCounter(counter)
		var stream [5]byte
		c.XORKeyStream(stream[:], stream[:])
		copy(mask[:], stream[:])
		return mask, nil
	}
	return mask, errUnsupportedSuite
}

// ReconstructPacketNumber expands a truncated QUIC packet number relative to
// the largest successfully received packet number (-1 if none), per RFC 9000
// section 17.1. pnLen must be in [1,4].
func ReconstructPacketNumber(truncated uint64, pnLen int, largestReceived int64) (uint64, error) {
	if pnLen < 1 || pnLen > 4 || largestReceived < -1 || largestReceived >= 1<<62 || truncated >= uint64(1)<<uint(pnLen*8) {
		return 0, errInvalidPacket
	}
	pnNbits := uint(pnLen * 8)
	expected := uint64(0)
	if largestReceived >= 0 {
		expected = uint64(largestReceived) + 1
	}
	window := uint64(1) << pnNbits
	halfWindow := window / 2
	mask := window - 1
	candidate := (expected & ^mask) | truncated
	if candidate+halfWindow <= expected && candidate+window < 1<<62 {
		candidate += window
	} else if candidate > expected+halfWindow && candidate >= window {
		candidate -= window
	}
	if candidate >= 1<<62 {
		return 0, errInvalidPacket
	}
	return candidate, nil
}

// NextOneRTT derives the next application traffic key generation using the
// version-specific key update label. RFC 9001 and RFC 9369 keep the header
// protection key stable across key updates, so the result reuses this HP key.
func (k *Keys) NextOneRTT() (*Keys, error) {
	if k == nil || k.secret == nil || (k.suite != TLSAES128GCM_SHA256 && k.suite != TLSAES256GCM_SHA384 && k.suite != TLSChaCha20Poly1305SHA256) {
		return nil, errInvalidKey
	}
	hashFn, _, _ := suiteParameters(k.suite)
	_, _, _, kuLabel, err := labelsForVersion(k.version)
	if err != nil {
		return nil, err
	}
	nextSecret, err := expandLabel(hashFn, k.secret, kuLabel, nil, hashFn().Size())
	if err != nil {
		return nil, err
	}
	next, err := KeysFromTrafficSecretForVersion(nextSecret, k.suite, k.version)
	if err != nil {
		return nil, err
	}
	return newKeys(next.secret, next.key, next.iv, k.hpKey, k.suite, k.version)
}

func labelsForVersion(version Version) (key, iv, hp, ku string, err error) {
	switch version {
	case Version1:
		return "quic key", "quic iv", "quic hp", "quic ku", nil
	case Version2:
		return "quicv2 key", "quicv2 iv", "quicv2 hp", "quicv2 ku", nil
	default:
		return "", "", "", "", fmt.Errorf("%w: unsupported QUIC version 0x%08x", errInvalidKey, uint32(version))
	}
}

// CipherSuite returns the TLS suite associated with these keys.
func (k *Keys) CipherSuite() Suite {
	if k == nil {
		return 0
	}
	return k.suite
}

// QUICVersion returns the QUIC version used to derive this key set.
func (k *Keys) QUICVersion() Version {
	if k == nil {
		return 0
	}
	return k.version
}

// TrafficSecret returns a defensive copy of the traffic secret, if this key
// set was derived from one. Initial keys are also represented by their derived
// client/server secret.
func (k *Keys) TrafficSecret() []byte {
	if k == nil {
		return nil
	}
	return clone(k.secret)
}

func suiteParameters(s Suite) (func() hash.Hash, int, error) {
	switch s {
	case TLSAES128GCM_SHA256, TLSChaCha20Poly1305SHA256:
		return sha256.New, keyLengthForSuite(s), nil
	case TLSAES256GCM_SHA384:
		return sha512.New384, 32, nil
	default:
		return nil, 0, errUnsupportedSuite
	}
}
func keyLengthForSuite(s Suite) int {
	if s == TLSChaCha20Poly1305SHA256 {
		return chacha20poly1305.KeySize
	}
	return 16
}

func hkdfExtract(newHash func() hash.Hash, salt, ikm []byte) []byte {
	if salt == nil {
		salt = make([]byte, newHash().Size())
	}
	h := hmac.New(newHash, salt)
	_, _ = h.Write(ikm)
	return h.Sum(nil)
}
func expandLabel(newHash func() hash.Hash, secret []byte, label string, context []byte, length int) ([]byte, error) {
	fullLabel := []byte("tls13 " + label)
	if len(fullLabel) > 255 || len(context) > 255 || length < 0 || length > math.MaxUint16 {
		return nil, errInvalidKey
	}
	info := make([]byte, 2+1+len(fullLabel)+1+len(context))
	binary.BigEndian.PutUint16(info[:2], uint16(length))
	info[2] = byte(len(fullLabel))
	copy(info[3:], fullLabel)
	offset := 3 + len(fullLabel)
	info[offset] = byte(len(context))
	copy(info[offset+1:], context)
	return hkdfExpand(newHash, secret, info, length)
}
func hkdfExpand(newHash func() hash.Hash, prk, info []byte, length int) ([]byte, error) {
	hLen := newHash().Size()
	if length > 255*hLen {
		return nil, errInvalidKey
	}
	out := make([]byte, 0, length)
	var previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		h := hmac.New(newHash, prk)
		_, _ = h.Write(previous)
		_, _ = h.Write(info)
		_, _ = h.Write([]byte{counter})
		previous = h.Sum(nil)
		remaining := length - len(out)
		if remaining < len(previous) {
			out = append(out, previous[:remaining]...)
		} else {
			out = append(out, previous...)
		}
	}
	return out, nil
}
func clone(b []byte) []byte { return append([]byte(nil), b...) }

// EqualTrafficSecret compares secret values without data-dependent early exit.
func EqualTrafficSecret(a, b *Keys) bool {
	if a == nil || b == nil {
		return a == b
	}
	return len(a.secret) == len(b.secret) && subtle.ConstantTimeCompare(a.secret, b.secret) == 1
}
