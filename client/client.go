// Package client provides the LQUIC client endpoint. The endpoint owns a UDP
// socket and drives the LQUIC transport state machine; it does not delegate
// QUIC packet processing to another implementation.
package client

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

const defaultALPN = "lquic"

// QUICConfig aliases the common LQUIC endpoint configuration.
type QUICConfig = lquic.QUICConfig

// Config controls one outbound UDP QUIC connection.
type Config struct {
	TokenCache   TokenCache
	RemoteAddr   string
	TLSConfig    *tls.Config
	QUICConfig   *QUICConfig
	Enable0RTT   bool                   // enable use of cached TLS tickets for submitted replay-safe streams
	SessionCache tls.ClientSessionCache // defaults to an LRU cache when Enable0RTT is true
	// ConnectTimeout is the budget for resolution, dialing and handshake.
	// A deadline supplied to ConnectContext takes precedence.
	ConnectTimeout time.Duration
	// Resolver looks up RemoteAddr. Nil selects net.DefaultResolver.
	Resolver *net.Resolver
}

// NewSessionCache creates a standard TLS session cache used for TLS resumption
// and, when enabled, 0-RTT.
func NewSessionCache(capacity int) tls.ClientSessionCache {
	if capacity <= 0 {
		capacity = 64
	}
	return tls.NewLRUClientSessionCache(capacity)
}

// Client owns a UDP socket and a single LQUIC connection.
type Client struct {
	input        chan udpInput
	earlyBytes   uint64
	config       Config
	mu           sync.Mutex
	conn         *transport.Connection
	udp          *net.UDPConn
	ctx          context.Context
	cancel       context.CancelFunc
	loopCancel   context.CancelFunc
	closed       bool
	connecting   bool
	inputUsers   uint32 // packet readers and driver, protected by mu
	earlyStreams []transport.EarlyStream
	writer       sync.Mutex
	sender       transport.UDPSender[writeRoute]
	sockets      map[transport.Path]*udpio.Socket
	migrating    bool
}

func New(config Config) (*Client, error) {
	if strings.TrimSpace(config.RemoteAddr) == "" {
		return nil, errors.New("lquic client: RemoteAddr is required")
	}
	if config.TLSConfig == nil {
		return nil, errors.New("lquic client: TLSConfig is required")
	}
	if config.TLSConfig.MaxVersion != 0 && config.TLSConfig.MaxVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: TLSConfig.MaxVersion must allow TLS 1.3", lquic.ErrInvalidConfig)
	}
	if err := config.QUICConfig.Validate(); err != nil {
		return nil, err
	}
	config.TLSConfig = config.TLSConfig.Clone()
	config.QUICConfig = lquic.NormalizeQUICConfig(config.QUICConfig)
	if config.SessionCache != nil {
		config.TLSConfig.ClientSessionCache = config.SessionCache
	} else if config.Enable0RTT {
		if config.TLSConfig.ClientSessionCache == nil {
			config.SessionCache = NewSessionCache(64)
			config.TLSConfig.ClientSessionCache = config.SessionCache
		} else {
			config.SessionCache = config.TLSConfig.ClientSessionCache
		}
	}
	if len(config.TLSConfig.NextProtos) == 0 {
		config.TLSConfig.NextProtos = []string{defaultALPN}
	}
	if config.ConnectTimeout <= 0 {
		config.ConnectTimeout = 10 * time.Second
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Client{config: config, ctx: ctx, cancel: cancel}, nil
}

// Connect opens the UDP socket and waits for the QUIC/TLS handshake.
func (c *Client) Connect() error {
	return c.ConnectContext(context.Background())
}

// SubmitReplaySafeEarlyStream queues a complete client-initiated bidirectional stream
// for the next Connect call. The caller explicitly asserts that processing the
// payload more than once is safe. If the server rejects 0-RTT, LQUIC resends
// the same stream data after the handshake; servers must independently enforce
// their configured replay policy.
func (c *Client) SubmitReplaySafeEarlyStream(data []byte) error {
	if !c.config.Enable0RTT {
		return errors.New("lquic client: Enable0RTT is required for early stream submission")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.connecting || c.conn != nil {
		return errors.New("lquic client: early streams must be submitted before Connect")
	}
	if uint64(len(data)) > c.config.QUICConfig.MaxBufferedBytes-c.earlyBytes {
		return errors.New("lquic client: early stream queue exceeds MaxBufferedBytes")
	}
	c.earlyBytes += uint64(len(data))
	c.earlyStreams = append(c.earlyStreams, transport.EarlyStream{Data: append([]byte(nil), data...)})
	return nil
}

// ConnectContext connects with caller-controlled cancellation. A failed
// network attempt returns a *ConnectError. Once connected, canceling ctx
// does not affect the lifetime of the connection.
func (c *Client) ConnectContext(ctx context.Context) (err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return errors.New("lquic client: client is closed")
	}
	if c.conn != nil || c.connecting {
		c.mu.Unlock()
		return errors.New("lquic client: already connected")
	}
	c.connecting = true
	c.mu.Unlock()
	defer func() { c.mu.Lock(); c.connecting = false; c.mu.Unlock() }()
	connectCtx, cancelConnect := context.WithDeadline(ctx, deadlineOf(ctx, c.config.ConnectTimeout))
	defer cancelConnect()
	stopCloseWatch := context.AfterFunc(c.ctx, cancelConnect)
	defer stopCloseWatch()
	stage := StageResolve
	defer func() {
		if err != nil {
			err = &ConnectError{Stage: stage, Err: err}
			if logger := c.config.QUICConfig.Logger; logger != nil {
				logger.DebugContext(ctx, "lquic connection failed", "stage", string(stage), "timeout", errors.Is(err, context.DeadlineExceeded), "canceled", errors.Is(err, context.Canceled))
			}
		}
	}()
	remote, err := resolveUDPAddr(connectCtx, c.config.Resolver, c.config.RemoteAddr)
	if err != nil {
		return err
	}
	tlsConfig := c.config.TLSConfig.Clone()
	if tlsConfig.ServerName == "" && remote.IP != nil {
		// Match the behavior of mainstream QUIC clients: use the destination
		// host for SNI and the TLS session-cache key when the caller omitted it.
		host, _, _ := net.SplitHostPort(c.config.RemoteAddr)
		tlsConfig.ServerName = host
	}
	stage = StageDial
	socketConn, err := (&net.Dialer{}).DialContext(connectCtx, "udp", remote.String())
	if err != nil {
		return err
	}
	udp := socketConn.(*net.UDPConn)
	stage = StageHandshake
	socket := udpio.NewWithBuffers(udp, c.config.QUICConfig.UDPReadBuffer, c.config.QUICConfig.UDPWriteBuffer)
	initialDCID := make([]byte, 8)
	if _, err = rand.Read(initialDCID); err != nil {
		udp.Close()
		return err
	}
	localCID := make([]byte, 8)
	if _, err = rand.Read(localCID); err != nil {
		_ = udp.Close()
		return fmt.Errorf("generate connection ID: %w", err)
	}
	c.mu.Lock()
	early := make([]transport.EarlyStream, len(c.earlyStreams))
	for i, request := range c.earlyStreams {
		early[i] = transport.EarlyStream{Data: append([]byte(nil), request.Data...)}
	}
	c.mu.Unlock()
	cfg := transport.ConnConfig{StreamTrace: c.config.QUICConfig.StreamTrace, EnablePerformanceStats: c.config.QUICConfig.EnablePerformanceStats, SocketBuffers: socket.Buffers, EnableECN: socket.CanECN(), Role: transport.Client, TLSConfig: tlsConfig,
		LocalConnID: localCID, PeerConnID: initialDCID, InitialDestinationCID: initialDCID, HasInitialDestinationCID: true,
		MaxDatagramSize: 1200, Enable0RTT: c.config.Enable0RTT, EarlyStreams: early}
	if q := c.config.QUICConfig; q != nil {
		cfg.Version = wire.Version(q.QUICVersion)
		for _, v := range q.Versions {
			cfg.Versions = append(cfg.Versions, wire.Version(v))
		}
		cfg.Multipath = q.Multipath
		cfg.CongestionControl = q.CongestionControl
		cfg.QLog = q.QLog
		cfg.HandshakeTimeout = q.HandshakeTimeout
		cfg.KeepAlivePeriod = q.KeepAlivePeriod
		cfg.EnableDatagrams = q.EnableDatagrams
		cfg.MaxDatagramFrameSize = q.MaxDatagramFrameSize
		if q.MaxDatagramSize > 0 {
			cfg.MaxDatagramSize = q.MaxDatagramSize
		}
		cfg.TransportParameters = transport.TransportParameters{ResetStreamAt: q.EnableReliableStreamReset, MaxAckDelay: 25, AckDelayExponent: 3, DisableActiveMigration: q.DisableActiveMigration, InitialMaxData: q.InitialMaxData, ActiveConnectionIDLimit: q.ActiveConnectionIDLimit,
			InitialMaxStreamDataBidiLocal:  q.InitialMaxStreamDataBidiLocal,
			InitialMaxStreamDataBidiRemote: q.InitialMaxStreamDataBidiRemote,
			InitialMaxStreamDataUni:        q.InitialMaxStreamDataUni,
			InitialMaxStreamsBidi:          q.InitialMaxStreamsBidi, InitialMaxStreamsUni: q.InitialMaxStreamsUni,
			MaxIdleTimeout: uint64(q.MaxIdleTimeout / time.Millisecond)}
		cfg.AutoTuneReceiveWindow = q.AutoTuneReceiveWindow
		cfg.QuarterWindowUpdates = q.QuarterWindowUpdates
		cfg.Streams.MaxBufferedBytes = q.MaxBufferedBytes
		cfg.Streams.MaxStreamBufferedBytes = q.MaxStreamBufferedBytes
	}
	if c.config.QUICConfig.MaxDatagramSize == 0 && cfg.Multipath == nil {
		cfg.DiscoverMTU = socket.EnableDiscovery()
	}
	if cfg.Version == 0 {
		cfg.Version = wire.Version1
	}
	if len(cfg.Versions) == 0 {
		cfg.Versions = []wire.Version{cfg.Version, wire.Version2}
		if cfg.Version == wire.Version2 {
			cfg.Versions[1] = wire.Version1
		}
	}
	c.useAddressTokens(&cfg, tlsConfig.ServerName, remote)
	conn, err := transport.NewConnection(cfg)
	if err != nil {
		_ = udp.Close()
		return fmt.Errorf("initialize connection: %w", err)
	}
	// Keep one budget across Retry and any connection replacement caused by
	// version negotiation, including the synchronous Initial exchange.
	handshakeCtx := connectCtx
	if cfg.HandshakeTimeout > 0 {
		var cancel context.CancelFunc
		handshakeCtx, cancel = context.WithTimeoutCause(connectCtx, cfg.HandshakeTimeout, transport.ErrHandshakeTimeout)
		defer cancel()
	}
	if err = conn.Start(handshakeCtx); err != nil {
		_ = udp.Close()
		conn.Close(err)
		return fmt.Errorf("start: %w", err)
	}
	// This socket is private until the packet loop takes ownership.
	// Wake a blocked Initial read or write as soon as setup is canceled.
	stopInitial := context.AfterFunc(handshakeCtx, func() { _ = udp.Close() })
	conn, err = c.negotiateInitial(handshakeCtx, socket, conn, cfg)
	if !stopInitial() || handshakeCtx.Err() != nil {
		err = context.Cause(handshakeCtx)
	}
	if err != nil {
		_ = udp.Close()
		if conn != nil {
			conn.Close(err)
		}
		return fmt.Errorf("initial negotiation: %w", err)
	}
	loopCtx, loopCancel := context.WithCancel(c.ctx)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		loopCancel()
		_ = udp.Close()
		conn.Close(context.Canceled)
		return context.Canceled
	}
	c.input = make(chan udpInput, 64)
	c.conn, c.udp, c.loopCancel = conn, udp, loopCancel
	c.earlyStreams = nil
	c.sockets = map[transport.Path]*udpio.Socket{socketPath(socket): socket}
	c.mu.Unlock()
	_ = socket.SetReadDeadline(time.Time{})
	go c.packetLoop(loopCtx, socket, conn)
	go c.drive(loopCtx, conn)

	for {
		switch conn.State() {
		case transport.StateEstablished:
			return nil
		case transport.StateClosing, transport.StateDraining, transport.StateClosed:
			err := conn.Err()
			if err == nil {
				err = errors.New("connection closed during handshake")
			}
			_ = c.Close()
			return err
		}
		select {
		case <-handshakeCtx.Done():
			err := context.Cause(handshakeCtx)
			// The packet loop can close the client concurrently when the
			// transport timer fires. Preserve the original failure.
			if cause := conn.Err(); cause != nil && errors.Is(err, context.Canceled) {
				err = cause
			}
			conn.Close(err)
			_ = c.Close()
			return err
		case <-loopCtx.Done():
			if err := conn.Err(); err != nil {
				return fmt.Errorf("lquic client: handshake: %w", err)
			}
			return errors.New("lquic client: connection stopped during handshake")
		case <-conn.HandshakeDone():
		}
	}
}

func deadlineOf(ctx context.Context, fallback time.Duration) time.Time {
	if d, ok := ctx.Deadline(); ok {
		return d
	}
	return time.Now().Add(fallback)
}

// Conn returns the LQUIC connection after Connect has started it.
func (c *Client) Conn() (*transport.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn == nil {
		return nil, errors.New("lquic client: not connected")
	}
	return c.conn, nil
}

// Close stops packet processing and closes the connection and UDP socket.
func (c *Client) Close() error {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	conn, cancel := c.conn, c.cancel
	var sockets []*udpio.Socket
	for _, s := range c.sockets {
		sockets = append(sockets, s)
	}
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if conn != nil {
		if conn.State() == transport.StateEstablished {
			_ = conn.CloseWithTransportError(0, 0, "")
		}
		// Bound the last flush, including a writer already in the Go poller.
		for _, socket := range sockets {
			_ = socket.SetWriteDeadline(time.Now().Add(250 * time.Millisecond))
		}
		c.flush(conn)
		if conn.Err() == nil {
			conn.Close(errors.New("client closed"))
		} else {
			conn.Close(conn.Err())
		}
	}
	var err error
	for _, socket := range sockets {
		err = errors.Join(err, socket.Close())
	}
	// The final flush no longer needs the routes. A reader retains its
	// own socket until it finishes, including any unconsumed GRO segments.
	c.mu.Lock()
	c.sockets = nil
	c.releaseInputLocked()
	c.mu.Unlock()
	return err
}

// negotiateInitial accepts one stateless negotiation before the first
// authenticated response. A Retry preserves the current TLS flight.
func (c *Client) negotiateInitial(ctx context.Context, udp *udpio.Socket, conn *transport.Connection, cfg transport.ConnConfig) (*transport.Connection, error) {
	version := cfg.Version
	switched := false
	retried := false
	// The socket already hands out owned datagrams. Keep the current packet
	// through Retry or version processing, then return it before the next
	// read. This also avoids growing the handshake goroutine's stack for
	// a private maximum-size UDP buffer.
	var data []byte
	defer func() { udpio.ReleaseDatagram(data) }()
	for {
		if err := context.Cause(ctx); err != nil {
			return conn, err
		}
		if conn.State() == transport.StateClosed {
			return conn, conn.Err()
		}
		packets := conn.DrainPathDatagrams()
		for i, packet := range packets {
			if _, err := udp.WriteToUDP(packet.Data, nil, packet.ECN); err != nil {
				transport.ReleaseBatch(conn, packets)
				return conn, fmt.Errorf("send Initial: %w", err)
			}
			if conn.StreamTraceEnabled() {
				transport.RecordDatagramsSent(packets[i : i+1])
			}
		}
		transport.ReleaseBatch(conn, packets)
		// Before the packet loop starts, service transport deadlines even
		// when unusable datagrams keep arriving. A fresh timeout per read
		// would postpone Initial retransmission until the socket goes quiet.
		readUntil := conn.NextDeadline()
		if now := time.Now(); !readUntil.IsZero() && !now.Before(readUntil) {
			if err := conn.OnTimer(now); err != nil {
				return conn, err
			}
			continue
		}
		if deadline, ok := ctx.Deadline(); ok && (readUntil.IsZero() || deadline.Before(readUntil)) {
			readUntil = deadline
		}
		if err := udp.SetReadDeadline(readUntil); err != nil {
			return conn, fmt.Errorf("set Initial read deadline: %w", err)
		}
		udpio.ReleaseDatagram(data)
		data = nil
		var ecn uint8
		var err error
		data, _, ecn, err = udp.ReadDatagram()
		if err == nil {
			if h, _, parseErr := wire.ParseHeader(data, 0); parseErr == nil && h.Form == wire.LongHeader {
				if h.Type == wire.PacketVersionNegotiation {
					if switched || retried || !bytesEqual(h.DestConnID, cfg.LocalConnID) || !bytesEqual(h.SrcConnID, cfg.InitialDestinationCID) || containsVersion(h.VersionList, version) {
						continue
					}
					selected, ok := selectPreferredVersion(h.VersionList, version, cfg.Versions)
					if !ok {
						return conn, errors.New("server offered no supported QUIC version")
					}
					conn.Close(errors.New("restarting after Version Negotiation"))
					cfg.Version = selected
					cfg.AfterVersionNegotiation = true
					cfg.InitialToken = nil
					cfg.InitialDestinationCID = make([]byte, 8)
					if _, err = rand.Read(cfg.InitialDestinationCID); err != nil {
						return nil, err
					}
					cfg.PeerConnID = cfg.InitialDestinationCID
					conn, err = transport.NewConnection(cfg)
					if err != nil {
						return nil, err
					}
					if err = conn.Start(ctx); err != nil {
						return conn, err
					}
					version, switched = selected, true
					continue
				}
				if h.Type == wire.PacketRetry {
					accepted, e := conn.ApplyRetry(data)
					if e != nil {
						return conn, e
					}
					retried = retried || accepted
					continue
				}
			}
			if err = conn.HandleDatagramFrom(data, socketPath(udp), ecn); err != nil {
				return conn, err
			}
			if conn.ReceivedInitial() || conn.State() >= transport.StateClosing {
				return conn, nil
			}
			continue
		}
		if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
			return conn, fmt.Errorf("read UDP during initial negotiation: %w", err)
		}
	}
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func containsVersion(versions []wire.Version, wanted wire.Version) bool {
	for _, version := range versions {
		if version == wanted {
			return true
		}
	}
	return false
}

func selectVersion(versions []wire.Version, current wire.Version) (wire.Version, bool) {
	return selectPreferredVersion(versions, current, []wire.Version{wire.Version1, wire.Version2})
}
func selectPreferredVersion(versions []wire.Version, current wire.Version, preferences []wire.Version) (wire.Version, bool) {
	for _, preferred := range preferences {
		if preferred != current && containsVersion(versions, preferred) {
			return preferred, true
		}
	}
	return 0, false
}
