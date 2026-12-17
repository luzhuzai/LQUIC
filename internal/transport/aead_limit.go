package transport

import (
	"errors"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
)

// ErrAEADLimit is AEAD_LIMIT_REACHED (RFC 9001 section 6.6).
var ErrAEADLimit = errors.New("transport: AEAD_LIMIT_REACHED")

const (
	aesPacketLimit = 1 << 23
	// Leave room for packets sent while waiting for handshake confirmation
	// or an ACK that allows the next key phase.
	updateMargin = 1024
)

// Count once across all paths using this key. Only called after pacing,
// congestion control and amplification checks have admitted a packet.
func (c *Connection) reserveSealLocked(level tlsquic.EncryptionLevel) error {
	if c.keysWrite[level].CipherSuite() != packetprotection.TLSChaCha20Poly1305SHA256 && c.sealed[level] >= aesPacketLimit-updateMargin {
		if level == tlsquic.LevelApplication && c.state == StateEstablished {
			// If an update isn't permitted yet, enforce the hard limit below.
			_ = c.initiateKeyUpdateLocked(time.Now())
		}
		if c.sealed[level] >= aesPacketLimit {
			return c.exhaustAEADLocked()
		}
	}
	c.sealed[level]++
	return nil
}

// A failed packet counts once even when we try multiple read generations.
// The integrity budget spans the connection, including discarded keys.
func (c *Connection) failedOpenLocked(keys *packetprotection.Keys) error {
	c.failedAuth++
	if keys.CipherSuite() == packetprotection.TLSChaCha20Poly1305SHA256 {
		c.chachaUsed = true
	}
	if c.failedAuth >= 1<<52 || c.chachaUsed && c.failedAuth >= 1<<36 {
		return c.exhaustAEADLocked()
	}
	return ErrDiscardPacket
}

// At the hard limit even an encrypted CONNECTION_CLOSE is unsafe.
func (c *Connection) exhaustAEADLocked() error {
	c.closeErr = ErrAEADLimit
	if c.streamManager != nil {
		c.streamManager.AbortReads()
	}
	if c.tls != nil {
		_ = c.tls.Close()
	}
	c.finishClosedLocked()
	return ErrAEADLimit
}
