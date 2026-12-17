// Package tlsquic adapts crypto/tls QUICConn events for LQUIC's transport.
// It owns no packet or connection state: callers feed reassembled CRYPTO stream
// bytes and install the returned traffic keys in their packet spaces.
package tlsquic

import (
	"context"
	"crypto/tls"
	"errors"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
)

// Role identifies which endpoint is using this TLS connection.
type Role uint8

const (
	Client Role = iota
	Server
)

// EncryptionLevel identifies the QUIC encryption level associated with TLS
// CRYPTO bytes or a traffic key.
type EncryptionLevel uint8

const (
	LevelInitial EncryptionLevel = iota
	LevelEarly
	LevelHandshake
	LevelApplication
)

// EventKind is a transport-facing TLS event type.
type EventKind uint8

const (
	NoEvent EventKind = iota
	ReadKeys
	WriteKeys
	WriteCrypto
	PeerTransportParameters
	TransportParametersRequired
	RejectedEarlyData
	HandshakeDone
	ResumeSession
	StoreSession
	TLSFailure
)

// Event contains an owned copy of TLS event data. For ReadKeys and WriteKeys,
// Keys is derived from Secret and Suite. For WriteCrypto, Data contains CRYPTO
// stream bytes whose offset is managed by the transport.
type Event struct {
	Kind         EventKind
	Level        EncryptionLevel
	Suite        packetprotection.Suite
	Secret       []byte
	Keys         *packetprotection.Keys
	Data         []byte
	Err          error
	SessionState *tls.SessionState
}

// Conn serializes all operations on crypto/tls.QUICConn. A transport should
// route each TLS event loop through this object; it must not call the wrapped
// QUICConn directly.
type Conn struct {
	mu              sync.Mutex
	q               *tls.QUICConn
	version         packetprotection.Version
	originalVersion packetprotection.Version
}

// InitialKeys are directional Initial keys for the endpoint represented by
// Conn. QUIC Initial keys are based on the actual client-chosen Initial DCID.
type InitialKeys struct {
	Read  *packetprotection.Keys
	Write *packetprotection.Keys
}

// NewClient creates a QUIC TLS client and derives its Initial keys from dcid.
func NewClient(config *tls.Config, dcid []byte) (*Conn, InitialKeys, error) {
	return NewClientForVersion(config, dcid, packetprotection.Version1)
}

// NewClientForVersion creates a QUIC TLS client for version and derives its
// Initial keys from dcid. The existing NewClient constructor remains a v1
// alias for source compatibility.
func NewClientForVersion(config *tls.Config, dcid []byte, version packetprotection.Version) (*Conn, InitialKeys, error) {
	if config == nil {
		return nil, InitialKeys{}, errors.New("tlsquic: nil TLS client config")
	}
	config, err := quicTLSConfig(config)
	if err != nil {
		return nil, InitialKeys{}, err
	}
	clientKey, serverKey, err := packetprotection.InitialSecretsForVersion(dcid, version)
	if err != nil {
		return nil, InitialKeys{}, err
	}
	return &Conn{q: tls.QUICClient(&tls.QUICConfig{TLSConfig: config.Clone(), EnableSessionEvents: true}), version: version, originalVersion: version}, InitialKeys{Read: serverKey, Write: clientKey}, nil
}

// NewServer creates a QUIC TLS server and derives its Initial keys from the
// client's actual Initial DCID. The caller must select the matching DCID from
// the received Initial packet before creating the connection.
func NewServer(config *tls.Config, dcid []byte) (*Conn, InitialKeys, error) {
	return NewServerForVersion(config, dcid, packetprotection.Version1)
}

// NewServerForVersion creates a QUIC TLS server for version and derives its
// Initial keys from the client's actual Initial DCID. The caller must select
// the matching DCID from the received Initial packet before creating the
// connection. The existing NewServer constructor remains a v1 alias.
func NewServerForVersion(config *tls.Config, dcid []byte, version packetprotection.Version) (*Conn, InitialKeys, error) {
	if config == nil {
		return nil, InitialKeys{}, errors.New("tlsquic: nil TLS server config")
	}
	config, err := quicTLSConfig(config)
	if err != nil {
		return nil, InitialKeys{}, err
	}
	clientKey, serverKey, err := packetprotection.InitialSecretsForVersion(dcid, version)
	if err != nil {
		return nil, InitialKeys{}, err
	}
	return &Conn{q: tls.QUICServer(&tls.QUICConfig{TLSConfig: config.Clone(), EnableSessionEvents: true}), version: version, originalVersion: version}, InitialKeys{Read: clientKey, Write: serverKey}, nil
}

// quicTLSConfig enforces the TLS 1.3 minimum required by QUIC while preserving
// the caller's configuration. crypto/tls QUICConn rejects a TLS 1.2 minimum.
func quicTLSConfig(config *tls.Config) (*tls.Config, error) {
	cloned := config.Clone()
	if cloned.MaxVersion != 0 && cloned.MaxVersion < tls.VersionTLS13 {
		return nil, errors.New("tlsquic: QUIC requires TLS 1.3 but TLS MaxVersion is lower")
	}
	if cloned.MinVersion < tls.VersionTLS13 {
		cloned.MinVersion = tls.VersionTLS13
	}
	return cloned, nil
}

// QUICVersion returns the QUIC version whose packet protection keys this
// connection derives.
func (c *Conn) QUICVersion() packetprotection.Version {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.version
}

// SetVersion selects the labels for subsequently delivered TLS traffic secrets.
func (c *Conn) SetVersion(v packetprotection.Version) { c.mu.Lock(); c.version = v; c.mu.Unlock() }

// SetTransportParameters configures the local QUIC transport parameters. Call
// it before Start so the TLS ClientHello/EncryptedExtensions includes them.
func (c *Conn) SetTransportParameters(params []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.q.SetTransportParameters(append([]byte(nil), params...))
}

// Start begins the TLS handshake asynchronously using ctx for cancellation.
func (c *Conn) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.q.Start(ctx)
}

// HandleCrypto passes contiguous, reassembled CRYPTO stream bytes at level to
// crypto/tls. The transport must perform CRYPTO offset reassembly first.
func (c *Conn) HandleCrypto(level EncryptionLevel, data []byte) error {
	tl, err := toTLSLevel(level)
	if err != nil {
		return err
	}
	owned := append([]byte(nil), data...)
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.q.HandleData(tl, owned)
}

// NextEvent returns the next TLS event, copying event-owned bytes before
// releasing the serialization lock. QUICNoEvent is returned as NoEvent.
func (c *Conn) NextEvent() Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.q.NextEvent()
	out := Event{Level: fromTLSLevel(e.Level), Suite: packetprotection.Suite(e.Suite), Data: append([]byte(nil), e.Data...), SessionState: e.SessionState}
	version := c.version
	if e.Level == tls.QUICEncryptionLevelEarly {
		version = c.originalVersion
	}
	switch e.Kind {
	case tls.QUICNoEvent:
		out.Kind = NoEvent
	case tls.QUICSetReadSecret:
		out.Kind = ReadKeys
		out.Secret = append([]byte(nil), e.Data...)
		out.Keys, out.Err = packetprotection.KeysFromTrafficSecretForVersion(out.Secret, out.Suite, version)
	case tls.QUICSetWriteSecret:
		out.Kind = WriteKeys
		out.Secret = append([]byte(nil), e.Data...)
		out.Keys, out.Err = packetprotection.KeysFromTrafficSecretForVersion(out.Secret, out.Suite, version)
	case tls.QUICWriteData:
		out.Kind = WriteCrypto
	case tls.QUICTransportParameters:
		out.Kind = PeerTransportParameters
	case tls.QUICTransportParametersRequired:
		out.Kind = TransportParametersRequired
	case tls.QUICRejectedEarlyData:
		out.Kind = RejectedEarlyData
	case tls.QUICHandshakeDone:
		out.Kind = HandshakeDone
	case tls.QUICResumeSession:
		out.Kind = ResumeSession
	case tls.QUICStoreSession:
		out.Kind = StoreSession
	case tls.QUICErrorEvent:
		out.Kind, out.Err = TLSFailure, e.Err
	default:
		out.Kind = TLSFailure
		out.Err = errors.New("tlsquic: unhandled crypto/tls QUIC event")
	}
	return out
}

// StoreSession persists a session received in a StoreSession event using the
// ClientSessionCache configured on the original tls.Config.
func (c *Conn) StoreSession(state *tls.SessionState) error {
	if state == nil {
		return errors.New("tlsquic: nil TLS session state")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.q.StoreSession(state)
}

// SendSessionTicket sends one server ticket after the handshake. extra is
// application metadata carried through tls.SessionState.Extra on resumption.
func (c *Conn) SendSessionTicket(earlyData bool, extra [][]byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	owned := make([][]byte, len(extra))
	for i := range extra {
		owned[i] = append([]byte(nil), extra[i]...)
	}
	return c.q.SendSessionTicket(tls.QUICSessionTicketOptions{EarlyData: earlyData, Extra: owned})
}

// ConnectionState returns the standard TLS connection state snapshot.
func (c *Conn) ConnectionState() tls.ConnectionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.q.ConnectionState()
}

// Close cancels an in-progress handshake and releases TLS resources.
func (c *Conn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.q.Close()
}

func toTLSLevel(level EncryptionLevel) (tls.QUICEncryptionLevel, error) {
	switch level {
	case LevelInitial:
		return tls.QUICEncryptionLevelInitial, nil
	case LevelEarly:
		return tls.QUICEncryptionLevelEarly, nil
	case LevelHandshake:
		return tls.QUICEncryptionLevelHandshake, nil
	case LevelApplication:
		return tls.QUICEncryptionLevelApplication, nil
	default:
		return 0, errors.New("tlsquic: invalid encryption level")
	}
}
func fromTLSLevel(level tls.QUICEncryptionLevel) EncryptionLevel { return EncryptionLevel(level) }
