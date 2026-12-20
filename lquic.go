// Package lquic exposes LQUIC's from-scratch QUIC transport primitives.
// TLS 1.3 cryptographic handshakes are integrated through Go's QUIC TLS API;
// packet protection, framing, transport state, stream handling, recovery and
// congestion accounting are implemented in this repository.
package lquic

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/multipath"
	"github.com/luzhuzai/LQUIC/qlog"
)

// ErrStatelessReset identifies the peer's loss of connection state.
// ErrNoSpareCID allows callers to retry rotation after a replacement arrives.
var (
	ErrIdleTimeout      = transport.ErrIdleTimeout
	ErrHandshakeTimeout = transport.ErrHandshakeTimeout
	ErrStatelessReset   = transport.ErrStatelessReset
	ErrNoSpareCID       = transport.ErrNoSpareCID
)

// Conn is an LQUIC transport connection.
type Conn = transport.Connection

// Stream is a QUIC stream owned by a connection's stream manager.
type Stream = transport.Stream

// ConnConfig configures one native LQUIC connection.
type ConnConfig = transport.ConnConfig

type Path = transport.Path
type OutboundDatagram = transport.OutboundDatagram

// QUICConfig contains the transport limits currently exposed by the native
// UDP endpoints. Zero values are filled with practical endpoint defaults so
// an unconfigured connection can open ordinary application streams.
type QUICConfig struct {
	// Logger receives setup and HTTP/3 failures without peer-supplied text.
	// Handlers run synchronously. Leave nil to disable structured logging.
	Logger *slog.Logger
	// QLog records connection and packet events. Close it after the endpoint.
	QLog *qlog.Recorder
	// EnablePerformanceStats collects local wait histograms and queue counters.
	EnablePerformanceStats bool
	// StreamTrace enables local per-stream timing. The callback can run
	// concurrently and under protocol locks. It must not block or call back
	// into LQUIC. StreamSent is reported by managed UDP endpoints only.
	StreamTrace func(StreamEvent)
	// AutoTuneReceiveWindow allows sustained consumption to grow receive
	// windows up to the configured connection and stream buffer budgets.
	AutoTuneReceiveWindow bool
	// QuarterWindowUpdates requests credit updates after 25% consumption
	// instead of 50% when receive window tuning is enabled.
	QuarterWindowUpdates   bool
	Multipath              *multipath.Config
	DisableActiveMigration bool
	// QUICVersion is the client's initial wire version. Zero selects the
	// first entry in Versions, or QUIC v1 if the list is empty.
	QUICVersion uint32
	Versions    []uint32 // ordered wire versions, set by ConfigureVersions
	// CongestionControl selects "newreno" (default), "reno", "cubic", "bbr",
	// "bbr2" (alias "bbrv2"), or experimental "auto". Auto starts each
	// path with NewReno and can switch to BBRv1 and back during a transfer.
	CongestionControl         string
	EnableReliableStreamReset bool
	EnableDatagrams           bool
	MaxDatagramFrameSize      uint64
	MaxDatagramSize           int
	// Per-socket buffer hints in bytes. Negative values preserve OS defaults.
	// Zero grows small receive buffers and leaves send buffers unchanged.
	// On Linux the automatic setting retries a capped receive queue with
	// SO_RCVBUFFORCE if the process already has permission.
	UDPReadBuffer, UDPWriteBuffer  int
	ActiveConnectionIDLimit        uint64 // maximum number of peer CIDs to retain, defaults to four
	InitialMaxData                 uint64
	InitialMaxStreamDataBidiLocal  uint64
	InitialMaxStreamDataBidiRemote uint64
	InitialMaxStreamDataUni        uint64
	InitialMaxStreamsBidi          uint64
	InitialMaxStreamsUni           uint64
	MaxBufferedBytes               uint64
	MaxStreamBufferedBytes         uint64
	MaxIdleTimeout                 time.Duration
	// HandshakeTimeout bounds the entire TLS handshake, including Retry and
	// version negotiation. Zero leaves the idle and caller deadlines in force.
	HandshakeTimeout time.Duration
	// KeepAlivePeriod requests a PING after a period of inactivity, capped
	// at half the negotiated idle timeout. Zero disables keep-alives.
	KeepAlivePeriod time.Duration
}

// NormalizeQUICConfig returns a copy with defaults for commonly required
// endpoint limits. Callers that need protocol-level zero stream limits can use
// ConnConfig with NewConnection to set those limits explicitly.
func NormalizeQUICConfig(config *QUICConfig) *QUICConfig {
	var normalized QUICConfig
	if config != nil {
		normalized = *config
		if config.Multipath != nil {
			v := *config.Multipath
			normalized.Multipath = &v
		}
		normalized.Versions = append([]uint32(nil), config.Versions...)
		if normalized.QUICVersion == 0 && len(normalized.Versions) > 0 {
			normalized.QUICVersion = normalized.Versions[0]
		}
	}
	if normalized.ActiveConnectionIDLimit == 0 {
		normalized.ActiveConnectionIDLimit = 4
	}
	if normalized.InitialMaxData == 0 {
		normalized.InitialMaxData = 16 << 20
	}
	if normalized.InitialMaxStreamDataBidiLocal == 0 {
		normalized.InitialMaxStreamDataBidiLocal = 1 << 20
	}
	if normalized.InitialMaxStreamDataBidiRemote == 0 {
		normalized.InitialMaxStreamDataBidiRemote = 1 << 20
	}
	if normalized.InitialMaxStreamDataUni == 0 {
		normalized.InitialMaxStreamDataUni = 1 << 20
	}
	if normalized.InitialMaxStreamsBidi == 0 {
		normalized.InitialMaxStreamsBidi = 100
	}
	if normalized.InitialMaxStreamsUni == 0 {
		normalized.InitialMaxStreamsUni = 100
	}
	if normalized.MaxBufferedBytes == 0 {
		normalized.MaxBufferedBytes = 32 << 20
	}
	if normalized.MaxStreamBufferedBytes == 0 {
		normalized.MaxStreamBufferedBytes = 1 << 20
	}
	if normalized.MaxIdleTimeout == 0 {
		normalized.MaxIdleTimeout = 30 * time.Second
	}
	return &normalized
}

// ConnectionState is the local transport lifecycle state.
type ConnectionState = transport.ConnState

const (
	StateInitial     = transport.StateInitial
	StateHandshaking = transport.StateHandshaking
	StateEstablished = transport.StateEstablished
	StateClosing     = transport.StateClosing
	StateDraining    = transport.StateDraining
	StateClosed      = transport.StateClosed
)

// AwaitHandshake waits until the native QUIC/TLS handshake completes or the
// connection closes or ctx is canceled.
func AwaitHandshake(ctx context.Context, conn *Conn) error {
	if conn == nil {
		return errors.New("lquic: nil connection")
	}

	for {
		switch conn.State() {
		case transport.StateEstablished:
			return nil
		case transport.StateClosing, transport.StateDraining, transport.StateClosed:
			if err := conn.Err(); err != nil {
				return err
			}
			return errors.New("lquic: connection closed before handshake completion")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-conn.HandshakeDone():
		}
	}
}
