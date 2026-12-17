package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

const (
	retryTokenLifetime = 10 * time.Minute
	retryTokenMaxSize  = 256
)

var retryTokenMagic = []byte{'L', 'Q', 'R', 'T', 1}

type retryTokenClaims struct {
	Version                wire.Version
	OriginalDestinationCID []byte
	RetrySourceCID         []byte
	ClientSourceCID        []byte
}

// retryTokenManager creates address-bound, authenticated Retry tokens that
// bind the original destination CID, Retry SCID, client SCID, and QUIC version.
type retryTokenManager struct {
	key [32]byte
	now func() time.Time
}

func newRetryTokenManager() (*retryTokenManager, error) {
	m := &retryTokenManager{now: time.Now}
	if _, err := rand.Read(m.key[:]); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *retryTokenManager) issue(addr *net.UDPAddr, claims retryTokenClaims) ([]byte, error) {
	if m == nil || addr == nil || (claims.Version != wire.Version1 && claims.Version != wire.Version2) {
		return nil, errors.New("lquic server: invalid Retry token inputs")
	}
	if len(claims.OriginalDestinationCID) > wire.MaxConnectionIDLen || len(claims.RetrySourceCID) > wire.MaxConnectionIDLen || len(claims.ClientSourceCID) > wire.MaxConnectionIDLen || equalCID(claims.OriginalDestinationCID, claims.RetrySourceCID) {
		return nil, errors.New("lquic server: invalid Retry token connection IDs")
	}
	address := []byte(addr.String())
	if len(address) == 0 || len(address) > 255 {
		return nil, errors.New("lquic server: invalid Retry token address")
	}
	issued := m.now().Unix()
	payload := make([]byte, 0, 5+8+4+1+len(address)+1+len(claims.OriginalDestinationCID)+1+len(claims.RetrySourceCID)+1+len(claims.ClientSourceCID)+sha256.Size)
	payload = append(payload, retryTokenMagic...)
	var stamp [8]byte
	binary.BigEndian.PutUint64(stamp[:], uint64(issued))
	payload = append(payload, stamp[:]...)
	var version [4]byte
	binary.BigEndian.PutUint32(version[:], uint32(claims.Version))
	payload = append(payload, version[:]...)
	payload = append(payload, byte(len(address)))
	payload = append(payload, address...)
	payload = append(payload, byte(len(claims.OriginalDestinationCID)))
	payload = append(payload, claims.OriginalDestinationCID...)
	payload = append(payload, byte(len(claims.RetrySourceCID)))
	payload = append(payload, claims.RetrySourceCID...)
	payload = append(payload, byte(len(claims.ClientSourceCID)))
	payload = append(payload, claims.ClientSourceCID...)
	mac := hmac.New(sha256.New, m.key[:])
	_, _ = mac.Write(payload)
	payload = append(payload, mac.Sum(nil)...)
	if len(payload) > retryTokenMaxSize {
		return nil, errors.New("lquic server: Retry token exceeds size limit")
	}
	return payload, nil
}

func equalCID(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

func (m *retryTokenManager) validate(addr *net.UDPAddr, token []byte) (retryTokenClaims, error) {
	var claims retryTokenClaims
	if m == nil || addr == nil || len(token) < len(retryTokenMagic)+8+4+1+1+1+1+sha256.Size || len(token) > retryTokenMaxSize {
		return claims, errors.New("lquic server: invalid Retry token")
	}
	macOffset := len(token) - sha256.Size
	mac := hmac.New(sha256.New, m.key[:])
	_, _ = mac.Write(token[:macOffset])
	if subtle.ConstantTimeCompare(mac.Sum(nil), token[macOffset:]) != 1 {
		return claims, errors.New("lquic server: invalid Retry token authentication")
	}
	p := token[:macOffset]
	if len(p) < len(retryTokenMagic) || subtle.ConstantTimeCompare(p[:len(retryTokenMagic)], retryTokenMagic) != 1 {
		return claims, errors.New("lquic server: invalid Retry token format")
	}
	off := len(retryTokenMagic)
	issued := int64(binary.BigEndian.Uint64(p[off : off+8]))
	off += 8
	claims.Version = wire.Version(binary.BigEndian.Uint32(p[off : off+4]))
	off += 4
	if claims.Version != wire.Version1 && claims.Version != wire.Version2 {
		return retryTokenClaims{}, errors.New("lquic server: Retry token version is unsupported")
	}
	addrLen := int(p[off])
	off++
	if addrLen == 0 || addrLen > len(p)-off {
		return retryTokenClaims{}, errors.New("lquic server: malformed Retry token address")
	}
	if subtle.ConstantTimeCompare(p[off:off+addrLen], []byte(addr.String())) != 1 || len(addr.String()) != addrLen {
		return retryTokenClaims{}, errors.New("lquic server: Retry token address mismatch")
	}
	off += addrLen
	readCID := func() ([]byte, error) {
		if off >= len(p) {
			return nil, errors.New("lquic server: malformed Retry token CID")
		}
		n := int(p[off])
		off++
		if n > wire.MaxConnectionIDLen || n > len(p)-off {
			return nil, errors.New("lquic server: malformed Retry token CID")
		}
		cid := append([]byte(nil), p[off:off+n]...)
		off += n
		return cid, nil
	}
	var err error
	if claims.OriginalDestinationCID, err = readCID(); err != nil {
		return retryTokenClaims{}, err
	}
	if claims.RetrySourceCID, err = readCID(); err != nil {
		return retryTokenClaims{}, errors.New("lquic server: malformed Retry token claims")
	}
	if claims.ClientSourceCID, err = readCID(); err != nil || off != len(p) {
		return retryTokenClaims{}, errors.New("lquic server: malformed Retry token claims")
	}
	age := m.now().Sub(time.Unix(issued, 0))
	if age < 0 || age > retryTokenLifetime {
		return retryTokenClaims{}, fmt.Errorf("lquic server: Retry token expired or not yet valid")
	}
	return claims, nil
}
