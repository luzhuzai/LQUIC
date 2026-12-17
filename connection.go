package lquic

import (
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// ConnectionCloseError is returned by Conn.Err for local or peer protocol closes.
// Use errors.As with *ConnectionCloseError to distinguish QUIC and HTTP/3 codes.
type ConnectionCloseError = transport.ConnectionCloseError

// ConnectionStats reports protected packet counts, loss and current path timing.
type ConnectionStats = transport.ConnectionStats

// Role determines the handshake direction and stream ID space.
type Role = transport.Role

const (
	ClientRole Role = transport.Client
	ServerRole Role = transport.Server
)

// Version is the wire version used by ConnConfig. The UDP endpoint helpers
// ConfigureVersions and QUICConfig use the uint32 QUICVersion1/2 constants.
type Version = wire.Version

const (
	Version1 Version = wire.Version1
	Version2 Version = wire.Version2
)

// VersionInformation describes the authenticated RFC 9368 version offer.
type VersionInformation = transport.VersionInformation

// TransportParameters sets local QUIC limits. MaxIdleTimeout and MaxAckDelay
// are in milliseconds. Zero stream counts and data limits grant no credit.
type TransportParameters = transport.TransportParameters

// StreamConfig bounds receive buffering across the connection and per stream.
// ConnConfig.TransportParameters supplies the advertised flow control limits.
type StreamConfig = streams.Config

// EarlyStream is a replay-safe request submitted for 0-RTT delivery.
type EarlyStream = transport.EarlyStream

// StreamPriority describes RFC 9218 urgency and incremental scheduling.
type StreamPriority = transport.StreamPriority

// StreamManager is the collection returned by Conn.Streams. Applications
// should use connection and stream methods to open, send and receive data.
type StreamManager = streams.Manager

// Errors from the packet and stream APIs can be checked with errors.Is.
var (
	ErrDiscardPacket      = transport.ErrDiscardPacket
	ErrTransportParameter = transport.ErrTransportParameter
	ErrVersionNegotiation = transport.ErrVersionNegotiation
	ErrKeyUpdateError     = transport.ErrKeyUpdateError
	ErrAEADLimit          = transport.ErrAEADLimit
	ErrPeerStreamLimit    = transport.ErrPeerStreamLimit
	ErrStreamClosed       = streams.ErrStreamClosed
	ErrWouldBlock         = streams.ErrWouldBlock
)

// NewConnection creates a QUIC connection for a caller-owned packet loop.
// It opens no socket and starts no timer. Set TLSConfig with a common ALPN,
// the local and peer connection IDs, and the client's Initial destination
// connection ID on both endpoints. Configure stream credit explicitly.
//
// Call Start once, pass incoming UDP payloads to HandleDatagram and regularly
// call OnTimer even without input. DrainDatagrams transfers pending packets to
// the caller for transmission. Use HandleDatagramFrom and DrainPathDatagrams
// instead when tracking addresses or ECN. Keep driving the loop while using
// blocking stream methods or awaiting a handshake. The client and server
// packages provide managed UDP endpoints for applications that prefer them.
func NewConnection(config ConnConfig) (*Conn, error) {
	return transport.NewConnection(config)
}

// StreamEvent is a local timing sample delivered to QUICConfig.StreamTrace.
type StreamEvent = transport.StreamEvent
type StreamEventKind = transport.StreamEventKind

const (
	StreamOpened        = transport.StreamOpened
	StreamQueued        = transport.StreamQueued
	StreamSent          = transport.StreamSent
	StreamReceived      = transport.StreamReceived
	StreamHandlerDone   = transport.StreamHandlerDone
	StreamPacingBlocked = transport.StreamPacingBlocked
)
