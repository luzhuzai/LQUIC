// Package routingcid implements the QUIC-LB block-cipher connection ID format
// from draft-ietf-quic-load-balancers-22 and exposes routable IDs to LQUIC
// endpoints and load balancers.
package routingcid

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
)

var (
	ErrInvalidConfig = errors.New("routingcid: invalid QUIC-LB configuration")
	ErrInvalidCID    = errors.New("routingcid: invalid QUIC-LB connection ID")
)

// Config describes one QUIC-LB configuration. ServerID is the server's
// allocated routing identifier. Key is either empty (visible server IDs) or a
// 16-byte AES-128 key. ConfigID is the three-bit configuration rotation value;
// 7 is reserved by the draft. NonceLen must be 4..18 and ServerID+Nonce must
// fit in the 19 bytes available after the first octet.
type Config struct {
	ServerID []byte
	Key      []byte
	NonceLen int
	ConfigID uint8
}

// Generator creates unique, routable QUIC connection IDs.
type Generator struct {
	serverID []byte
	key      []byte
	nonceLen int
	configID uint8
	length   int
}

// New validates and creates a QUIC-LB generator.
func New(config Config) (*Generator, error) {
	if len(config.ServerID) < 1 || config.NonceLen < 4 || config.NonceLen > 18 ||
		len(config.ServerID)+config.NonceLen > 19 || config.ConfigID > 6 ||
		(len(config.Key) != 0 && len(config.Key) != 16) {
		return nil, ErrInvalidConfig
	}
	return &Generator{
		serverID: append([]byte(nil), config.ServerID...),
		key:      append([]byte(nil), config.Key...),
		nonceLen: config.NonceLen,
		configID: config.ConfigID,
		length:   1 + len(config.ServerID) + config.NonceLen,
	}, nil
}

// ConnectionIDLen returns the configured CID length.
func (g *Generator) ConnectionIDLen() int { return g.length }

// GenerateConnectionID creates a unique, routable connection ID.
func (g *Generator) GenerateConnectionID() ([]byte, error) {
	plain := make([]byte, len(g.serverID)+g.nonceLen)
	copy(plain, g.serverID)
	if _, err := io.ReadFull(rand.Reader, plain[len(g.serverID):]); err != nil {
		return nil, fmt.Errorf("routingcid: generate nonce: %w", err)
	}
	out := make([]byte, g.length)
	out[0] = g.configID<<5 | byte(len(plain)) // self-describing length
	if len(g.key) == 0 {
		copy(out[1:], plain)
	} else {
		block, _ := aes.NewCipher(g.key)
		ciphertext := encrypt(block, plain)
		copy(out[1:], ciphertext)
	}
	return out, nil
}

// Decode extracts the Server ID from a QUIC-LB CID. serverIDLen and nonceLen
// must match the configuration used by the server. Supplying an empty key
// decodes an unencrypted configuration.
func Decode(cid []byte, configID uint8, serverIDLen, nonceLen int, key []byte) ([]byte, error) {
	b := cid
	plainLen := serverIDLen + nonceLen
	if len(b) != plainLen+1 || serverIDLen < 1 || nonceLen < 4 || plainLen > 19 ||
		configID > 6 || b[0]>>5 != configID || int(b[0]&0x1f) != plainLen ||
		(len(key) != 0 && len(key) != 16) {
		return nil, ErrInvalidCID
	}
	plain := append([]byte(nil), b[1:]...)
	if len(key) != 0 {
		block, _ := aes.NewCipher(key)
		plain = decrypt(block, plain)
	}
	return append([]byte(nil), plain[:serverIDLen]...), nil
}

func encrypt(block cipher.Block, plain []byte) []byte {
	if len(plain) == aes.BlockSize {
		out := make([]byte, aes.BlockSize)
		block.Encrypt(out, plain)
		return out
	}
	left, right := split(plain)
	for pass := byte(1); pass <= 4; pass++ {
		switch pass {
		case 1:
			right = xor(right, truncate(aesRound(block, len(plain), pass, left), len(right)))
			clearOddRight(plain, right)
		case 2:
			left = xor(left, truncate(aesRound(block, len(plain), pass, right), len(left)))
			clearOddLeft(plain, left)
		case 3:
			right = xor(right, truncate(aesRound(block, len(plain), pass, left), len(right)))
			clearOddRight(plain, right)
		case 4:
			left = xor(left, truncate(aesRound(block, len(plain), pass, right), len(left)))
			clearOddLeft(plain, left)
		}
	}
	return join(left, right, len(plain)%2 != 0)
}

func decrypt(block cipher.Block, ciphertext []byte) []byte {
	if len(ciphertext) == aes.BlockSize {
		out := make([]byte, aes.BlockSize)
		block.Decrypt(out, ciphertext)
		return out
	}
	left, right := split(ciphertext)
	for pass := byte(4); pass >= 1; pass-- {
		switch pass {
		case 4:
			left = xor(left, truncate(aesRound(block, len(ciphertext), pass, right), len(left)))
			clearOddLeft(ciphertext, left)
		case 3:
			right = xor(right, truncate(aesRound(block, len(ciphertext), pass, left), len(right)))
			clearOddRight(ciphertext, right)
		case 2:
			left = xor(left, truncate(aesRound(block, len(ciphertext), pass, right), len(left)))
			clearOddLeft(ciphertext, left)
		case 1:
			right = xor(right, truncate(aesRound(block, len(ciphertext), pass, left), len(right)))
			clearOddRight(ciphertext, right)
		}
	}
	return join(left, right, len(ciphertext)%2 != 0)
}

func aesRound(block cipher.Block, length int, pass byte, input []byte) []byte {
	var in, out [aes.BlockSize]byte
	copy(in[:], input)
	in[14], in[15] = byte(length), pass
	block.Encrypt(out[:], in[:])
	return out[:]
}

func split(v []byte) ([]byte, []byte) {
	half := (len(v) + 1) / 2
	rightStart := half
	if len(v)%2 != 0 {
		rightStart--
	}
	left, right := append([]byte(nil), v[:half]...), append([]byte(nil), v[rightStart:]...)
	if len(v)%2 != 0 {
		left[len(left)-1] &= 0xf0
		right[0] &= 0x0f
	}
	return left, right
}

func join(left, right []byte, odd bool) []byte {
	if !odd {
		return append(append([]byte(nil), left...), right...)
	}
	out := make([]byte, 0, len(left)+len(right)-1)
	out = append(out, left[:len(left)-1]...)
	out = append(out, left[len(left)-1]&0xf0|right[0]&0x0f)
	out = append(out, right[1:]...)
	return out
}

func xor(a, b []byte) []byte {
	out := make([]byte, len(a))
	for i := range a {
		out[i] = a[i] ^ b[i]
	}
	return out
}

func truncate(b []byte, n int) []byte { return b[:n] }

func clearOddRight(plain, right []byte) {
	if len(plain)%2 != 0 {
		right[0] &= 0x0f
	}
}

func clearOddLeft(plain, left []byte) {
	if len(plain)%2 != 0 {
		left[len(left)-1] &= 0xf0
	}
}
