// Package server provides the LQUIC UDP server endpoint. It routes invariant
// headers by connection ID and delegates packet/TLS processing to LQUIC's own
// transport.Connection state machine.
package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

const defaultALPN = "lquic"
const connectionIDLen = 8

// QUICConfig aliases the common LQUIC endpoint configuration.
type QUICConfig = lquic.QUICConfig

// ConnectionIDGenerator creates unique, fixed-length server connection IDs.
// Implement ConnectionIDLen() int to use a length other than eight bytes.
// A routingcid.Generator implements both methods.
type ConnectionIDGenerator interface {
	GenerateConnectionID() ([]byte, error)
}

// Config controls the UDP server. EarlyDataPolicy must explicitly approve a
// resumed session before LQUIC accepts 0-RTT. The callback is responsible for
// replay protection and must only approve sessions whose early operations are
// safe under replay. Applications must also inspect transport.Stream.WasEarlyData
// and enforce request-level policy; TLS cannot inspect stream contents here.
// LQUIC does not provide a shared anti-replay database, so callback approval
// must rely on application replay state or restrict early requests to
// idempotent operations.
// ConnectionIDGenerator supplies rotating server CIDs; nil selects
// cryptographically random IDs. The server's first source CID identifies the
// connection internally, independently of the client's Initial DCID.
type Config struct {
	Addr string
	// Optional unicast listeners advertised in the preferred_address TLS
	// parameter. Use port 0 to have the system allocate a port.
	PreferredIPv4, PreferredIPv6 string
	TLSConfig                    *tls.Config
	QUICConfig                   *QUICConfig
	ConnectionIDGenerator        ConnectionIDGenerator
	// StatelessResetKey enables recovery after a restart when the same key
	// and CID length are configured. Nil selects a fresh key per endpoint.
	// All server-issued CIDs under this key must be unique.
	StatelessResetKey *[32]byte
	MaxConnections    int
	// AddressTokenKey can be shared by endpoints serving the same name.
	// A nil key is generated for this endpoint. Retry and NEW_TOKEN values
	// are cryptographically separated even when using the same root key.
	AddressTokenKey          *[32]byte
	RequireAddressValidation bool                         // send a stateless Retry before allocating connection state
	Enable0RTT               bool                         // enable early-data tickets when a replay policy is configured
	EarlyDataPolicy          func(*tls.SessionState) bool // nil always declines 0-RTT
}

type acceptResult struct {
	conn *transport.Connection
	err  error
}
type peerConn struct {
	sendMu *sync.Mutex
	udp    *net.UDPConn
	conn   *transport.Connection
	addr   *net.UDPAddr
}

// Server owns its primary and preferred UDP sockets and shares a single
// connection routing table across them.
type Server struct {
	indexMACs sync.Pool
	scheduler *transport.Scheduler
	stopping  bool

	config                 Config
	mu                     sync.Mutex
	udp                    *net.UDPConn
	preferred4, preferred6 *net.UDPConn
	sockets                map[netip.AddrPort]*udpio.Socket
	ctx                    context.Context
	cancel                 context.CancelFunc
	started                bool
	closed                 bool
	active                 map[string]peerConn
	routes                 map[string]string // CID alias -> stable active connection key
	cidLen                 int
	resetKey, indexKey     [32]byte
	resetRoutes            map[[16]byte]map[string]struct{}
	retryTokens            *retryTokenManager
	accepted               chan acceptResult
	done                   chan struct{}
	closeOnce              sync.Once
	readErr                error
}

func New(config Config) (*Server, error) {
	if strings.TrimSpace(config.Addr) == "" {
		return nil, errors.New("lquic server: Addr is required")
	}
	if config.TLSConfig == nil {
		return nil, errors.New("lquic server: TLSConfig is required")
	}
	if config.TLSConfig.MaxVersion != 0 && config.TLSConfig.MaxVersion < tls.VersionTLS13 {
		return nil, fmt.Errorf("%w: TLSConfig.MaxVersion must allow TLS 1.3", lquic.ErrInvalidConfig)
	}
	if err := config.QUICConfig.Validate(); err != nil {
		return nil, err
	}
	config.TLSConfig = config.TLSConfig.Clone()
	// Connections use cloned tls.Config values. Give this endpoint one stable
	// ticket key so tickets issued on one connection can be resumed on another.
	if config.TLSConfig.SessionTicketKey == ([32]byte{}) {
		if _, err := rand.Read(config.TLSConfig.SessionTicketKey[:]); err != nil {
			return nil, fmt.Errorf("lquic server: generate TLS session ticket key: %w", err)
		}
	}
	config.QUICConfig = lquic.NormalizeQUICConfig(config.QUICConfig)
	if len(config.TLSConfig.NextProtos) == 0 {
		config.TLSConfig.NextProtos = []string{defaultALPN}
	}
	if config.MaxConnections <= 0 {
		config.MaxConnections = 1000
	}
	server := &Server{config: config, active: make(map[string]peerConn), routes: make(map[string]string), accepted: make(chan acceptResult, min(config.MaxConnections, 128)), done: make(chan struct{})}
	server.resetRoutes = make(map[[16]byte]map[string]struct{})
	if config.StatelessResetKey != nil {
		server.resetKey = *config.StatelessResetKey
	} else if _, err := rand.Read(server.resetKey[:]); err != nil {
		return nil, fmt.Errorf("lquic server: initialize reset key: %w", err)
	}
	if _, err := rand.Read(server.indexKey[:]); err != nil {
		return nil, fmt.Errorf("lquic server: initialize reset index: %w", err)
	}
	server.cidLen = connectionIDLen
	if sized, ok := config.ConnectionIDGenerator.(interface{ ConnectionIDLen() int }); ok {
		server.cidLen = sized.ConnectionIDLen()
		if server.cidLen < 1 || server.cidLen > wire.MaxConnectionIDLen {
			return nil, errors.New("lquic server: invalid connection ID length")
		}
	}
	tokens, err := newRetryTokenManager()
	if err != nil {
		return nil, fmt.Errorf("lquic server: initialize address token manager: %w", err)
	}
	if config.AddressTokenKey != nil {
		tokens.key = *config.AddressTokenKey
	}
	server.retryTokens = tokens
	return server, nil
}

// Start binds the UDP socket and starts the invariant-header demultiplexer.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("lquic server: server is closed")
	}
	if s.started {
		return errors.New("lquic server: already started")
	}
	addr, err := net.ResolveUDPAddr("udp", s.config.Addr)
	if err != nil {
		return fmt.Errorf("lquic server: resolve address: %w", err)
	}
	udp, err := net.ListenUDP("udp", addr)
	if err != nil {
		return fmt.Errorf("lquic server: listen UDP: %w", err)
	}
	p4, err := listenPreferred("udp4", s.config.PreferredIPv4)
	if err != nil {
		_ = udp.Close()
		return fmt.Errorf("lquic server: listen on preferred IPv4 address: %w", err)
	}
	p6, err := listenPreferred("udp6", s.config.PreferredIPv6)
	if err != nil {
		_ = udp.Close()
		if p4 != nil {
			_ = p4.Close()
		}
		return fmt.Errorf("lquic server: listen on preferred IPv6 address: %w", err)
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.udp, s.preferred4, s.preferred6 = udp, p4, p6
	s.sockets = make(map[netip.AddrPort]*udpio.Socket)
	for _, bound := range []*net.UDPConn{udp, p4, p6} {
		if bound != nil {
			socket := udpio.NewWithBuffers(bound, s.config.QUICConfig.UDPReadBuffer, s.config.QUICConfig.UDPWriteBuffer)
			s.sockets[localEndpoint(bound)] = socket
			if s.config.QUICConfig.MaxDatagramSize == 0 && s.config.QUICConfig.Multipath == nil {
				socket.Discovery = socket.EnableDiscovery()
			}
		}
	}
	s.scheduler = transport.NewScheduler()
	s.started = true
	go s.packetLoop(s.ctx)
	return nil
}

func (s *Server) handleDatagram(data []byte, addr *net.UDPAddr) {
	s.handleDatagramOn(s.udp, data, addr, 0)
}

func (s *Server) handleDatagramOn(udp *net.UDPConn, data []byte, addr *net.UDPAddr, ecn uint8) {
	// Preferred addresses are only valid for the connection that supplied
	// them. Never accept a new Initial or offer VN on these listeners.
	if udp != s.udp && (len(data) == 0 || data[0]&0x80 != 0) {
		return
	}
	if s.detectResetOn(udp, data, addr) {
		return
	}
	h, pnOff, err := wire.ParseHeader(data, s.cidLen)
	if err != nil {
		if packet, ok := versionNegotiationResponse(data); ok {
			if len(s.config.QUICConfig.Versions) > 0 {
				u, _ := wire.ParseUnsupportedVersionHeader(data)
				packet, _ = wire.EncodeVersionNegotiation(u.SrcConnID, u.DestConnID, s.versions())
			}
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if udp != nil && !closed {
				_, _ = udp.WriteToUDP(packet, addr)
			}
		}
		return
	}
	if h.Form == wire.LongHeader && h.Type == wire.PacketInitial && len(data) < 1200 {
		return
	}
	if h.Type == wire.PacketInitial && s.config.QUICConfig != nil && len(s.config.QUICConfig.Versions) > 0 && !slices.Contains(s.config.QUICConfig.Versions, uint32(h.Version)) {
		if packet, e := wire.EncodeVersionNegotiation(h.SrcConnID, h.DestConnID, s.versions()); e == nil {
			_, _ = udp.WriteToUDP(packet, addr)
		}
		return
	}
	key := string(h.DestConnID)
	s.mu.Lock()
	primary, routed := s.routes[key]
	entry, ok := s.active[primary]
	isNew := !routed || !ok
	if isNew {
		if s.stopping || s.closed {
			s.mu.Unlock()
			return
		}
		if h.Form == wire.ShortHeader {
			closed := s.closed
			s.mu.Unlock()
			if udp != nil && !closed {
				if packet := s.statelessReset(data, h); packet != nil {
					_, _ = udp.WriteToUDP(packet, addr)
				}
			}
			return
		}
		if h.Form != wire.LongHeader || h.Type != wire.PacketInitial || s.closed || len(s.active) >= s.config.MaxConnections {
			s.mu.Unlock()
			return
		}
		var retryClaims *retryTokenClaims
		addressValidated := false
		if bytes.HasPrefix(h.Token, retryTokenMagic) {
			claims, tokenErr := s.retryTokens.validate(addr, h.Token)
			if tokenErr != nil || claims.Version != h.Version || !equalCID(claims.RetrySourceCID, h.DestConnID) || !equalCID(claims.ClientSourceCID, h.SrcConnID) {
				cid, err := s.newCIDLocked(h)
				s.mu.Unlock()
				if err == nil && udp != nil {
					if packet := invalidTokenResponse(data, h, pnOff, cid); packet != nil {
						_, _ = udp.WriteToUDP(packet, addr)
					}
				}
				return
			}
			retryClaims = &claims
			addressValidated = true
		} else {
			if len(h.DestConnID) < 8 {
				s.mu.Unlock()
				return
			}
			addressValidated = s.retryTokens.validAddressToken(addr, h.Version, h.Token)
			if s.config.RequireAddressValidation && !addressValidated {
				packet, retryErr := s.makeRetryLocked(h, addr)
				s.mu.Unlock()
				if retryErr == nil && udp != nil && len(packet) <= len(data) {
					_, _ = udp.WriteToUDP(packet, addr)
				}
				return
			}
		}
		serverCID, err := s.newCIDLocked(h)
		if err != nil {
			s.mu.Unlock()
			return
		}
		q := s.config.QUICConfig
		cfg := transport.ConnConfig{Role: transport.Server, TLSConfig: s.config.TLSConfig,
			LocalConnID: serverCID, PeerConnID: append([]byte(nil), h.SrcConnID...),
			InitialDestinationCID: append([]byte(nil), h.DestConnID...), HasInitialDestinationCID: true, Version: h.Version, MaxDatagramSize: 1200,
			Enable0RTT: s.config.Enable0RTT, AcceptEarlyData: s.config.EarlyDataPolicy, AddressValidated: addressValidated}
		cfg.NewToken, err = s.retryTokens.issueAddressToken(addr, h.Version)
		if err != nil {
			s.mu.Unlock()
			return
		}
		stableKey := string(serverCID)
		primary = stableKey
		cfg.EnableECN = s.sockets[localEndpoint(udp)].CanECN()
		cfg.EnablePerformanceStats = s.config.QUICConfig.EnablePerformanceStats
		cfg.SocketBuffers = s.sockets[localEndpoint(udp)].Buffers
		cfg.DiscoverMTU = true
		for _, sock := range s.sockets {
			cfg.DiscoverMTU = cfg.DiscoverMTU && sock.Discovery
		}
		cfg.StatelessResetToken = s.resetToken
		cfg.OnPeerResetToken = func(token []byte, active bool) {
			s.indexPeerToken(token, stableKey, active)
		}
		// Allocate and reserve aliases under the routing lock. This keeps an
		// accidental collision out of the NEW_CONNECTION_ID frame.
		cfg.GenerateConnectionID = func() ([]byte, error) {
			s.mu.Lock()
			defer s.mu.Unlock()
			cid, err := s.newCIDLocked(wire.Header{})
			if err == nil {
				s.routes[string(cid)] = stableKey
			}
			return cid, err
		}
		cfg.OnLocalCID = func(cid []byte, active bool) {
			if active {
				return
			} // reserved by GenerateConnectionID
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.routes[string(cid)] == stableKey {
				delete(s.routes, string(cid))
			}
		}
		if retryClaims != nil {
			cfg.OriginalDestinationCID = append([]byte(nil), retryClaims.OriginalDestinationCID...)
			cfg.HasOriginalDestinationCID = true
			cfg.RetrySourceCID = append([]byte(nil), retryClaims.RetrySourceCID...)
			cfg.HasRetrySourceCID = true
		}
		if q != nil {
			cfg.Versions = s.versions()
			cfg.PreferVersions = len(q.Versions) > 0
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
			cfg.TransportParameters = transport.TransportParameters{ResetStreamAt: q.EnableReliableStreamReset, InitialMaxData: q.InitialMaxData, ActiveConnectionIDLimit: q.ActiveConnectionIDLimit,
				AckDelayExponent: 3, MaxAckDelay: 25, DisableActiveMigration: q.DisableActiveMigration,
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
		value, preferredCID, err := s.preferredParameterLocked(h, serverCID)
		if err != nil {
			s.mu.Unlock()
			return
		}
		if value != nil {
			cfg.TransportParameters.PreferredAddress = value
			cfg.TransportParameters.HasPreferredAddress = true
		}
		conn, e := transport.NewConnection(cfg)
		if e != nil {
			s.mu.Unlock()
			if q.Logger != nil {
				q.Logger.Debug("lquic server setup failed", "stage", "create")
			}
			return
		}
		if e = conn.Start(s.ctx); e != nil {
			conn.Close(e)
			s.mu.Unlock()
			if q.Logger != nil {
				q.Logger.Debug("lquic server setup failed", "stage", "handshake")
			}
			return
		}
		entry = peerConn{sendMu: new(sync.Mutex), conn: conn, addr: cloneUDPAddr(addr), udp: udp}
		s.active[stableKey] = entry
		if s.scheduler != nil {
			s.scheduler.Attach(conn, stableKey)
		}
		s.routes[key] = stableKey
		s.routes[stableKey] = stableKey
		if preferredCID != nil {
			s.routes[string(preferredCID)] = stableKey
		}
	}
	s.mu.Unlock()
	if entry.conn == nil || udp == nil {
		return
	}
	path := transport.Path{Local: localEndpoint(udp), Remote: addrPort(addr)}
	if err := entry.conn.HandleDatagramFrom(data, path, ecn); err != nil {
		entry.conn.Close(err)
	}
	if isNew {
		// A parseable header alone is insufficient for application admission.
		if !entry.conn.ReceivedInitial() || entry.conn.State() >= transport.StateClosing {
			s.flushPeer(primary, entry)
			s.removeConnection(primary)
			entry.conn.Close(errors.New("lquic server: invalid Initial"))
			return
		}
		select {
		case s.accepted <- acceptResult{conn: entry.conn}:
		default:
			s.removeConnection(primary)
			entry.conn.Close(errors.New("lquic server: accept queue full"))
			return
		}
	}
	s.flushPeer(primary, entry)
}

func (s *Server) removeConnection(primary string) {
	s.mu.Lock()
	e := s.active[primary]
	delete(s.active, primary)
	s.deleteRoutesForLocked(primary)
	s.mu.Unlock()
	if e.conn != nil && s.scheduler != nil {
		s.scheduler.Detach(e.conn)
	}
}

func (s *Server) deleteRoutesForLocked(primary string) {
	for index, peers := range s.resetRoutes {
		delete(peers, primary)
		if len(peers) == 0 {
			delete(s.resetRoutes, index)
		}
	}
	for alias, key := range s.routes {
		if key == primary {
			delete(s.routes, alias)
		}
	}
}

func sameUDPAddr(a, b *net.UDPAddr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Port == b.Port && a.Zone == b.Zone && a.IP.Equal(b.IP)
}

func (s *Server) newCIDLocked(h wire.Header) ([]byte, error) {
	for attempt := 0; attempt < 8; attempt++ {
		var cid []byte
		var err error
		if s.config.ConnectionIDGenerator != nil {
			cid, err = s.config.ConnectionIDGenerator.GenerateConnectionID()
		} else {
			cid = make([]byte, s.cidLen)
			_, err = rand.Read(cid)
		}
		if err != nil {
			return nil, err
		}
		if len(cid) != s.cidLen {
			return nil, errors.New("lquic server: generated connection ID has incorrect length")
		}
		_, routed := s.routes[string(cid)]
		_, active := s.active[string(cid)]
		if !routed && !active && !equalCID(cid, h.DestConnID) && !equalCID(cid, h.SrcConnID) {
			return append([]byte(nil), cid...), nil
		}
	}
	return nil, errors.New("lquic server: could not allocate a unique connection ID")
}

func (s *Server) makeRetryLocked(h wire.Header, addr *net.UDPAddr) ([]byte, error) {
	if s.retryTokens == nil {
		return nil, errors.New("lquic server: Retry token manager is unavailable")
	}
	retryCID, err := s.newCIDLocked(h)
	if err != nil {
		return nil, err
	}
	claims := retryTokenClaims{Version: h.Version, OriginalDestinationCID: h.DestConnID,
		RetrySourceCID: retryCID, ClientSourceCID: h.SrcConnID}
	token, err := s.retryTokens.issue(addr, claims)
	if err != nil {
		return nil, err
	}
	return wire.EncodeRetry(h.Version, h.SrcConnID, retryCID, token, h.DestConnID)
}

func versionNegotiationResponse(data []byte) ([]byte, bool) {
	if len(data) < 1200 {
		return nil, false
	}
	unsupported, ok := wire.ParseUnsupportedVersionHeader(data)
	if !ok {
		return nil, false
	}
	packet, err := wire.EncodeVersionNegotiation(unsupported.SrcConnID, unsupported.DestConnID, []wire.Version{wire.Version1, wire.Version2})
	return packet, err == nil
}

func cloneUDPAddr(a *net.UDPAddr) *net.UDPAddr {
	if a == nil {
		return nil
	}
	return &net.UDPAddr{IP: append(net.IP(nil), a.IP...), Port: a.Port, Zone: a.Zone}
}

// Accept returns the next connection accepted from a valid Initial packet.
func (s *Server) Accept(ctx context.Context) (*transport.Connection, error) {
	s.mu.Lock()
	started, closed, readErr := s.started, s.closed, s.readErr
	s.mu.Unlock()
	if !started {
		return nil, errors.New("lquic server: server is not started")
	}
	if closed {
		return nil, errors.New("lquic server: server is closed")
	}
	if readErr != nil {
		return nil, readErr
	}
	select {
	case result := <-s.accepted:
		return result.conn, result.err
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		s.mu.Lock()
		err := s.readErr
		s.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("lquic server: UDP endpoint stopped")
	}
}

// Addr returns the bound local UDP address, or nil before Start.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udp == nil {
		return nil
	}
	return s.udp.LocalAddr()
}

// Close stops the UDP loop and closes active connections. It is idempotent.
func (s *Server) Close() error {
	var closeErr error
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		cancel, sockets := s.cancel, s.sockets
		entries := make([]peerConn, 0, len(s.active))
		for _, e := range s.active {
			entries = append(entries, e)
		}
		s.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		for _, e := range entries {
			e.conn.Close(errors.New("server closed"))
			if s.scheduler != nil {
				s.scheduler.Detach(e.conn)
			}
		}
		s.mu.Lock()
		clear(s.active)
		clear(s.routes)
		clear(s.resetRoutes)
		s.mu.Unlock()
		for _, socket := range sockets {
			if err := socket.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
	})
	return closeErr
}

func (s *Server) versions() []wire.Version {
	var v []wire.Version
	for _, n := range s.config.QUICConfig.Versions {
		v = append(v, wire.Version(n))
	}
	return v
}
