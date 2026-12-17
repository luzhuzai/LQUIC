package server

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// NEW_TOKEN can be used from a different UDP port than the issuing
// connection. Its public bytes contain neither the old CID nor an address.
// Version and client IP are authenticated, and the timestamp is encrypted.
var addressTokenMagic = []byte{'L', 'Q', 'A', 'T', 1}

const addressTokenLifetime = 24 * time.Hour

func (m *retryTokenManager) addressAEAD() (cipher.AEAD, error) {
	mac := hmac.New(sha256.New, m.key[:])
	mac.Write([]byte("LQUIC address token v1"))
	key, err := aes.NewCipher(mac.Sum(nil))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(key)
}

func tokenContext(addr *net.UDPAddr, v wire.Version) []byte {
	data := binary.BigEndian.AppendUint32(nil, uint32(v))
	return append(data, addr.IP.To16()...)
}

func (m *retryTokenManager) issueAddressToken(addr *net.UDPAddr, v wire.Version) ([]byte, error) {
	aead, err := m.addressAEAD()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return nil, err
	}
	header := append(bytes.Clone(addressTokenMagic), nonce...)
	stamp := binary.BigEndian.AppendUint64(nil, uint64(m.now().Unix()))
	return aead.Seal(header, nonce, stamp, tokenContext(addr, v)), nil
}

func (m *retryTokenManager) validAddressToken(addr *net.UDPAddr, v wire.Version, token []byte) bool {
	if !bytes.HasPrefix(token, addressTokenMagic) {
		return false
	}
	aead, err := m.addressAEAD()
	if err != nil {
		return false
	}
	value := token[len(addressTokenMagic):]
	n := aead.NonceSize()
	if len(value) != n+8+aead.Overhead() {
		return false
	}
	stamp, err := aead.Open(nil, value[:n], value[n:], tokenContext(addr, v))
	if err != nil {
		return false
	}
	age := m.now().Sub(time.Unix(int64(binary.BigEndian.Uint64(stamp)), 0))
	return age >= 0 && age <= addressTokenLifetime
}

// An invalid Retry token cannot be repaired with another Retry. Check Initial
// protection before returning an INVALID_TOKEN close, without creating a TLS
// connection or retaining state for the closing period (RFC 9000 §8.1.2).
func invalidTokenResponse(data []byte, h wire.Header, pnOff int, serverCID []byte) []byte {
	clientKeys, serverKeys, err := packetprotection.InitialSecretsForVersion(h.DestConnID, packetprotection.Version(h.Version))
	if err != nil || h.PacketLen > len(data) || pnOff+20 > h.PacketLen {
		return nil
	}
	packet := bytes.Clone(data[:h.PacketLen])
	pnLen, pn, err := clientKeys.UnprotectHeader(packet, pnOff, true)
	if err != nil {
		return nil
	}
	if _, err = clientKeys.Open(pn, packet[:pnOff+pnLen], packet[pnOff+pnLen:]); err != nil {
		return nil
	}
	payload, err := (wire.ConnectionCloseFrame{ErrorCode: 0x0b}).AppendTo(nil)
	if err != nil {
		return nil
	}
	header, err := wire.EncodeHeader(wire.Header{Form: wire.LongHeader, Type: wire.PacketInitial, Version: h.Version,
		SrcConnID: serverCID, DestConnID: h.SrcConnID, PacketNumberLen: 1, Length: uint64(1 + len(payload) + 16)})
	if err != nil {
		return nil
	}
	pnOff = len(header)
	header = append(header, 0)
	sealed, err := serverKeys.Seal(0, header, payload)
	if err != nil {
		return nil
	}
	response := append(header, sealed...)
	if err := serverKeys.ProtectHeader(response, pnOff, true); err != nil {
		return nil
	}
	return response
}
