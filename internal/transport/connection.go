// Package transport owns the QUIC v1/v2 connection and packet state machines.
// tlsquic supplies only handshake bytes and directional traffic secrets.
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/luzhuzai/LQUIC/internal/congestion"
	"github.com/luzhuzai/LQUIC/internal/packetbuf"
	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"github.com/luzhuzai/LQUIC/multipath"
	"github.com/luzhuzai/LQUIC/qlog"
)

type Role uint8

const (
	Client Role = iota
	Server
)

type ConnState uint8

const (
	StateInitial ConnState = iota
	StateHandshaking
	StateEstablished
	StateClosing
	StateDraining
	StateClosed
)

// ConnConfig is immutable after NewConnection. InitialDestinationCID is the
// current Initial DCID and Initial-key input. After Retry it is the Retry
// packet's SCID; OriginalDestinationCID retains the DCID from the first Initial.
type ConnConfig struct {
	QLog                   *qlog.Recorder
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
	QuarterWindowUpdates                           bool
	DiscoverMTU                                    bool
	Multipath                                      *multipath.Config
	EnableECN                                      bool
	NewToken                                       []byte
	OnNewToken                                     func([]byte)
	Versions                                       []wire.Version
	PreferVersions                                 bool
	AfterVersionNegotiation                        bool
	Role                                           Role
	Version                                        wire.Version
	TLSConfig                                      *tls.Config
	LocalConnID, PeerConnID, InitialDestinationCID []byte
	HasInitialDestinationCID                       bool
	// OriginalDestinationCID is the DCID from the client's first Initial. It
	// differs from InitialDestinationCID after Retry, when the latter is the
	// Retry packet's SCID and the Initial-key input.
	OriginalDestinationCID    []byte
	HasOriginalDestinationCID bool
	RetrySourceCID            []byte
	HasRetrySourceCID         bool
	InitialToken              []byte
	AddressValidated          bool
	TransportParameters       TransportParameters
	Streams                   streams.Config
	MaxDatagramSize           int
	SocketBuffers             udpio.BufferStats
	CongestionControl         string // Defaults to NewReno. "auto" adapts independently on each path.
	EnableDatagrams           bool
	MaxDatagramFrameSize      uint64
	Enable0RTT                bool
	AcceptEarlyData           func(*tls.SessionState) bool
	EarlyStreams              []EarlyStream
	// HandshakeTimeout bounds the time from Start to TLS completion.
	// Zero leaves the handshake subject to the idle timeout.
	HandshakeTimeout time.Duration
	// KeepAlivePeriod enables periodic PINGs on an idle connection when positive.
	KeepAlivePeriod time.Duration
	// OnLocalCID is called when a server-issued routing CID becomes active or
	// retires. It must be safe to call while the connection lock is held.
	OnLocalCID func(cid []byte, active bool)
	// GenerateConnectionID optionally overrides the cryptographic default.
	GenerateConnectionID func() ([]byte, error)
	// StatelessResetToken derives a reset token for each CID the endpoint
	// issues. A nil callback uses independent random tokens for new CIDs.
	StatelessResetToken func(cid []byte) [16]byte
	// OnPeerResetToken indexes reset tokens for packets that cannot be
	// demultiplexed by CID. Called under the connection lock.
	OnPeerResetToken func(token []byte, active bool)
}

// EarlyStream is an application payload explicitly submitted as safe to
// replay after TLS rejects 0-RTT. It is sent on a client-initiated bidi stream.
type EarlyStream struct {
	Data []byte
}

const sessionTransportParametersExtra = "LQUIC-QUIC-TP-v1:"

type cryptoRx struct {
	next, highest uint64
	pages         *cryptoIndex
}
type queuedFrame struct {
	level tlsquic.EncryptionLevel
	frame wire.Frame
}

var (
	errAmplificationBlocked = errors.New("transport: outbound packet is waiting for anti-amplification credit")
	errCongestionBlocked    = errors.New("transport: outbound packet is waiting for congestion credit")
	errPacingBlocked        = errors.New("transport: outbound packet is waiting for BBR pacing")
	// ErrDiscardPacket marks unauthenticated or malformed packets that QUIC
	// endpoints must ignore without closing the connection.
	ErrDiscardPacket   = errors.New("transport: discard unauthenticated packet")
	ErrPeerStreamLimit = errors.New("transport: peer stream limit reached")
)

type Connection struct {
	writes                                        streams.SendQueue
	receiveLockWait                               time.Duration
	trace                                         *qlog.Trace
	connWindow                                    receiveWindow
	streamWindows                                 map[uint64]*receiveWindow
	perf                                          *PerformanceStats
	queuedAt                                      time.Time
	order                                         []queuedFrame
	ackScratch                                    []recovery.SentPacket
	txAck                                         wire.AckFrame
	bulk                                          *bulkWindow
	mtu                                           mtuState
	more                                          bool
	reclaimed                                     [2]uint64
	rxPacket, txPlain                             []byte
	opened                                        [2][]byte
	trialHeader                                   [48]byte
	txHeader                                      [1 + wire.MaxConnectionIDLen]byte
	decoded                                       wire.FrameDecoder
	spareBatch                                    []OutboundDatagram
	stats                                         ConnectionStats
	authenticatedParams                           bool
	earlyCount, earlyIndex                        int
	firstSendAfterReceive                         time.Time
	acceptedEarly                                 bool
	mp                                            *multiState
	originalVersion                               wire.Version
	versionDecided                                bool
	originalInitialRead                           *packetprotection.Keys
	clientHello                                   []byte
	sessionCache                                  *versionCache
	mu                                            sync.Mutex
	cfg                                           ConnConfig
	state                                         ConnState
	closeErr                                      error
	closeFrame                                    *wire.ConnectionCloseFrame
	closeLevel                                    tlsquic.EncryptionLevel
	closeDeadline, lastCloseSent                  time.Time
	closePTO                                      time.Duration
	tls                                           *tlsquic.Conn
	streamManager                                 *streams.Manager
	keysRead, keysWrite                           [4]*packetprotection.Keys
	keyUpdate                                     keyUpdateState
	sealed                                        [4]uint64
	failedAuth                                    uint64
	chachaUsed                                    bool
	cids                                          *cidState
	spaces                                        [3]pnSpace
	largestAcked                                  [3]int64
	crypto                                        [4]cryptoRx
	cryptoWrite                                   [4]uint64
	recovery                                      *recovery.Controller
	out                                           []OutboundDatagram
	paths                                         pathState
	pending                                       []queuedFrame
	streamPriorities                              map[uint64]StreamPriority
	priorityCursor                                [8]uint64
	peerTP                                        TransportParameters
	hasPeerTP                                     bool
	started                                       bool
	nextLocalBidiID, nextLocalUniID               uint64
	openedLocalBidi, openedLocalUni               uint64
	peerMaxStreamsBidi, peerMaxStreamsUni         uint64
	localMaxStreamsBidi, localMaxStreamsUni       uint64
	reapedIncoming                                map[uint64]*streams.Stream
	lastBidiStreamsBlocked, lastUniStreamsBlocked uint64
	hasBidiStreamsBlocked, hasUniStreamsBlocked   bool
	retiredStreams                                retiredStreams
	resetCodes                                    map[uint64]uint64
	bytesReceived, bytesSent                      uint64
	addressValidated                              bool
	peerInitialSourceCID                          []byte
	handshakeDoneSent                             bool

	earlyRequests  []EarlyStream
	earlyFrames    []wire.Frame
	earlyRejected  bool
	earlyAttempted bool
	cachedPeerTP   *TransportParameters

	handshakeConfirmed        bool
	tlsInput                  bool
	earlyDiscardAt            time.Time
	handshakeDeadline         time.Time
	lastPacketReceived        time.Time
	newToken                  []byte
	datagrams                 chan []byte
	incoming                  [2]incomingStreams
	creditChanged, creditTail [2]*streamWaiter
	reserved                  [2]uint64
	bidiStreamAvailable       chan struct{}
	uniStreamAvailable        chan struct{}
	activity                  chan struct{}
	scheduler                 *Scheduler
	job                       job
	driving                   bool
	pacingDue                 time.Time
	handshakeDone             chan struct{}
	handshakeSignaled         bool
	closed                    chan struct{}
	closeOnce                 sync.Once
}

func NewConnection(cfg ConnConfig) (*Connection, error) {
	if cfg.Role > Server || cfg.TLSConfig == nil {
		return nil, errors.New("transport: role and TLS config are required")
	}
	if cfg.HandshakeTimeout != 0 && cfg.HandshakeTimeout < time.Millisecond {
		return nil, errors.New("transport: HandshakeTimeout must be zero or at least 1ms")
	}
	if cfg.KeepAlivePeriod != 0 && cfg.KeepAlivePeriod < time.Millisecond {
		return nil, errors.New("transport: KeepAlivePeriod must be zero or at least 1ms")
	}
	if cfg.Role == Server && len(cfg.EarlyStreams) != 0 {
		return nil, errors.New("transport: early stream submissions are client-only")
	}
	if cfg.Version == 0 {
		cfg.Version = wire.Version1
	}
	if cfg.Version != wire.Version1 && cfg.Version != wire.Version2 {
		return nil, fmt.Errorf("transport: unsupported QUIC version %#x", uint32(cfg.Version))
	}
	if len(cfg.LocalConnID) > wire.MaxConnectionIDLen || len(cfg.PeerConnID) > wire.MaxConnectionIDLen || len(cfg.InitialDestinationCID) > wire.MaxConnectionIDLen || len(cfg.OriginalDestinationCID) > wire.MaxConnectionIDLen || len(cfg.RetrySourceCID) > wire.MaxConnectionIDLen || len(cfg.InitialToken) > 1<<16 {
		return nil, errors.New("transport: connection ID exceeds 20 bytes")
	}
	cfg.TransportParameters = cloneTransportParameters(cfg.TransportParameters)
	if cfg.MaxDatagramSize == 0 {
		cfg.MaxDatagramSize = 1200
	}
	if cfg.MaxDatagramSize > 65527 {
		return nil, errors.New("transport: datagram size exceeds 65527 bytes")
	}
	if cfg.MaxDatagramSize < 1200 {
		return nil, errors.New("transport: max datagram size must be at least 1200")
	}
	if !cfg.HasInitialDestinationCID {
		if len(cfg.InitialDestinationCID) > 0 {
			cfg.HasInitialDestinationCID = true
		} else if cfg.Role == Client && len(cfg.PeerConnID) > 0 {
			cfg.InitialDestinationCID = append([]byte(nil), cfg.PeerConnID...)
			cfg.HasInitialDestinationCID = true
		} else {
			return nil, errors.New("transport: Initial destination connection ID presence must be explicit, including for an empty CID")
		}
	}
	if cfg.Role == Client && cfg.HasRetrySourceCID {
		if !cfg.HasOriginalDestinationCID || len(cfg.InitialToken) == 0 || !equalCID(cfg.RetrySourceCID, cfg.InitialDestinationCID) {
			return nil, errors.New("transport: client Retry state requires the token, original destination CID, and Retry SCID as Initial DCID")
		}
	}
	if cfg.Role == Server && cfg.HasRetrySourceCID {
		if !cfg.HasOriginalDestinationCID || !equalCID(cfg.RetrySourceCID, cfg.InitialDestinationCID) {
			return nil, errors.New("transport: server Retry state requires original destination CID and Retry SCID as Initial DCID")
		}
	}
	if len(cfg.PeerConnID) == 0 && cfg.Role == Client && len(cfg.InitialDestinationCID) > 0 {
		cfg.PeerConnID = append([]byte(nil), cfg.InitialDestinationCID...)
	}
	cfg.LocalConnID = append([]byte(nil), cfg.LocalConnID...)
	cfg.PeerConnID = append([]byte(nil), cfg.PeerConnID...)
	cfg.InitialDestinationCID = append([]byte(nil), cfg.InitialDestinationCID...)
	cfg.OriginalDestinationCID = append([]byte(nil), cfg.OriginalDestinationCID...)
	cfg.RetrySourceCID = append([]byte(nil), cfg.RetrySourceCID...)
	cfg.InitialToken = append([]byte(nil), cfg.InitialToken...)
	if len(cfg.Versions) == 0 {
		cfg.Versions = []wire.Version{cfg.Version}
		if cfg.Version == wire.Version1 {
			cfg.Versions = append(cfg.Versions, wire.Version2)
		} else {
			cfg.Versions = append(cfg.Versions, wire.Version1)
		}
	} else {
		cfg.Versions = slices.Clone(cfg.Versions)
	}
	if !slices.Contains(cfg.Versions, cfg.Version) {
		return nil, ErrVersionNegotiation
	}
	for i, v := range cfg.Versions {
		if (v != wire.Version1 && v != wire.Version2) || slices.Contains(cfg.Versions[:i], v) {
			return nil, ErrVersionNegotiation
		}
	}
	cache := scopeSessionTickets(&cfg)
	p := cfg.TransportParameters
	// RFC 9000 §2.2 requires buffering up to the advertised limits.
	if cap := cfg.Streams.MaxBufferedBytes; cap != 0 {
		p.InitialMaxData = min(p.InitialMaxData, cap)
	}
	if cap := cfg.Streams.MaxStreamBufferedBytes; cap != 0 {
		p.InitialMaxStreamDataBidiLocal = min(p.InitialMaxStreamDataBidiLocal, cap)
		p.InitialMaxStreamDataBidiRemote = min(p.InitialMaxStreamDataBidiRemote, cap)
		p.InitialMaxStreamDataUni = min(p.InitialMaxStreamDataUni, cap)
	}
	if cfg.Multipath != nil {
		conf, err := multipath.NewClientConfig(cfg.Multipath.MaxPaths, cfg.Multipath.Policy)
		if err != nil {
			return nil, err
		}
		if len(cfg.LocalConnID) == 0 || len(cfg.PeerConnID) == 0 {
			return nil, errors.New("multipath: nonempty connection IDs required")
		}
		cfg.Multipath = conf
		p.HasInitialMaxPathID = true
		p.InitialMaxPathID = uint64(conf.MaxPaths - 1)
	}
	p.VersionInformation = &VersionInformation{Chosen: cfg.Version, Available: slices.Clone(cfg.Versions)}
	if cfg.EnableDatagrams && cfg.MaxDatagramFrameSize == 0 {
		cfg.MaxDatagramFrameSize = uint64(cfg.MaxDatagramSize)
	}
	if cfg.EnableDatagrams {
		p.MaxDatagramFrameSize = cfg.MaxDatagramFrameSize
	}
	p.InitialSourceCID = append([]byte(nil), cfg.LocalConnID...)
	p.HasInitialSourceCID = true
	var tc *tlsquic.Conn
	var initial tlsquic.InitialKeys
	var err error
	if cfg.Role == Client {
		p.HasOriginalDestinationCID = false
		p.OriginalDestinationCID = nil
		p.HasRetrySourceCID = false
		p.RetrySourceCID = nil
		b, e := EncodeTransportParameters(p, ClientParameters)
		if e != nil {
			return nil, e
		}
		tc, initial, err = tlsquic.NewClientForVersion(cfg.TLSConfig, cfg.InitialDestinationCID, packetprotection.Version(cfg.Version))
		if err == nil {
			tc.SetTransportParameters(b)
		}
	} else {
		if cfg.StatelessResetToken != nil && len(cfg.LocalConnID) != 0 {
			token := cfg.StatelessResetToken(cfg.LocalConnID)
			p.StatelessResetToken, p.HasStatelessResetToken = token[:], true
		}
		originalCID := cfg.InitialDestinationCID
		if cfg.HasOriginalDestinationCID || len(cfg.OriginalDestinationCID) != 0 {
			originalCID = cfg.OriginalDestinationCID
		}
		p.OriginalDestinationCID = append([]byte(nil), originalCID...)
		p.HasOriginalDestinationCID = true
		if cfg.HasRetrySourceCID || len(cfg.RetrySourceCID) != 0 {
			p.RetrySourceCID = append([]byte(nil), cfg.RetrySourceCID...)
			p.HasRetrySourceCID = true
		}
		_, e := EncodeTransportParameters(p, ServerParameters)
		if e != nil {
			return nil, e
		}
		tc, initial, err = tlsquic.NewServerForVersion(cfg.TLSConfig, cfg.InitialDestinationCID, packetprotection.Version(cfg.Version))
		// Defer server parameters until the client version offer has been processed.
	}
	if err != nil {
		return nil, err
	}
	cfg.TransportParameters = p
	maxRecvStream := p.InitialMaxStreamDataBidiLocal
	if p.InitialMaxStreamDataBidiRemote > maxRecvStream {
		maxRecvStream = p.InitialMaxStreamDataBidiRemote
	}
	if p.InitialMaxStreamDataUni > maxRecvStream {
		maxRecvStream = p.InitialMaxStreamDataUni
	}
	cfg.Streams.ReceiveMaxData = p.InitialMaxData
	cfg.Streams.ReceiveMaxStreamData = 0
	if cfg.Streams.MaxStreamBufferedBytes == 0 {
		cfg.Streams.MaxStreamBufferedBytes = maxRecvStream
	}
	cc, err := makeController(cfg)
	if err != nil {
		return nil, err
	}
	c := &Connection{cfg: cfg, state: StateInitial, tls: tc, streamManager: streams.NewManager(cfg.Streams), recovery: cc, bidiStreamAvailable: make(chan struct{}, 1), uniStreamAvailable: make(chan struct{}, 1), handshakeDone: make(chan struct{}), closed: make(chan struct{}), lastPacketReceived: time.Now(), addressValidated: cfg.AddressValidated, reapedIncoming: make(map[uint64]*streams.Stream)}
	// The local receive limit is fixed before the handshake. Allocate the
	// queue for 0-RTT too, even before the peer's parameters are known.
	if p.MaxDatagramFrameSize > 0 {
		c.datagrams = make(chan []byte, 64)
	}
	if cfg.EnablePerformanceStats {
		c.perf = new(PerformanceStats)
	}
	c.earlyCount = len(cfg.EarlyStreams)
	c.cfg.EarlyStreams = nil
	c.originalVersion = cfg.Version
	c.sessionCache = cache
	c.cids = newCIDState(cfg.LocalConnID, cfg.PeerConnID, p.ActiveConnectionIDLimit, 2)
	if len(p.StatelessResetToken) == 16 {
		initial := c.cids.local[0]
		initial.token = bytes.Clone(p.StatelessResetToken)
		c.cids.local[0] = initial
		c.cids.localTokens[string(initial.token)] = 0
	}
	if len(p.PreferredAddress) != 0 {
		cid, token := preferredAddressCID(p.PreferredAddress)
		if len(cid) != len(cfg.LocalConnID) {
			return nil, fmt.Errorf("%w: inconsistent preferred address CID length", ErrTransportParameter)
		}
		if _, err := c.cids.addLocal(cid, token); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrTransportParameter, err)
		}
	}
	for _, early := range cfg.EarlyStreams {
		c.earlyRequests = append(c.earlyRequests, EarlyStream{Data: append([]byte(nil), early.Data...)})
	}
	c.recovery.SetClientRole(cfg.Role == Client)
	c.peerMaxStreamsBidi = 0
	c.peerMaxStreamsUni = 0
	c.localMaxStreamsBidi = p.InitialMaxStreamsBidi
	c.localMaxStreamsUni = p.InitialMaxStreamsUni
	if cfg.Role == Server {
		c.nextLocalBidiID = 1
		c.nextLocalUniID = 3
	} else {
		c.nextLocalUniID = 2
	}
	c.keysRead[0], c.keysWrite[0] = initial.Read, initial.Write
	for i := range c.spaces {
		c.spaces[i].largest = -1

	}
	for i := range c.largestAcked {
		c.largestAcked[i] = -1
	}
	return c, nil
}

func (c *Connection) Start(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.started {
		return errors.New("transport: connection already started")
	}
	if c.state >= StateClosing {
		return errors.New("transport: connection closed")
	}
	if c.cfg.HandshakeTimeout > 0 {
		c.handshakeDeadline = time.Now().Add(c.cfg.HandshakeTimeout)
	}
	if c.cfg.QLog != nil {
		c.trace = c.cfg.QLog.StartTrace(c.cfg.Role == Server)
	}
	if err := c.tls.Start(ctx); err != nil {
		return c.failLocked(err)
	}
	c.started = true
	c.state = StateHandshaking
	if c.cfg.Role == Client {
		if err := c.pumpTLSLocked(); err != nil {
			return c.failLocked(err)
		}
		if err := c.flushLocked(); err != nil {
			return c.failLocked(err)
		}
	}
	return nil
}

func (c *Connection) HandleDatagram(datagram []byte) error {
	return c.HandleDatagramFrom(datagram, Path{}, 0)
}

func (c *Connection) HandleDatagramFrom(datagram []byte, path Path, ecn uint8) error {
	wait := c.lockForStream()
	defer c.mu.Unlock()
	c.receiveLockWait = wait
	return c.handleInputLocked(datagram, path, ecn, false)
}

// Receive processes one packet of a bounded endpoint batch. A false result
// allows the router to check the original bytes for another peer's reset.
// The owner runs RunDue before returning to its event loop.
func (s *Scheduler) Receive(c *Connection, datagram []byte, path Path, ecn uint8) (bool, error) {
	wait := c.lockForStream()
	defer c.mu.Unlock()
	c.receiveLockWait = wait
	before := c.stats.PacketsReceived
	err := c.handleInputLocked(datagram, path, ecn, true)
	return c.stats.PacketsReceived != before, err
}
func (c *Connection) handleInputLocked(datagram []byte, path Path, ecn uint8, batch bool) error {
	c.driving = true
	defer func() { c.driving = false }()
	if c.state == StateDraining {
		return nil
	}
	if c.state == StateClosed {
		return errors.New("transport: connection closed")
	}
	if !c.started {
		return errors.New("transport: Start must be called before HandleDatagram")
	}
	if c.state == StateHandshaking && !c.handshakeDeadline.IsZero() && !time.Now().Before(c.handshakeDeadline) {
		c.expireLocked(ErrHandshakeTimeout)
		return nil
	}
	if path == (Path{}) {
		path = c.paths.active
	}
	if c.paths.active == (Path{}) {
		c.paths.active = path
	}
	if path != c.paths.active {
		if !c.handshakeConfirmed || len(datagram) == 0 || datagram[0]&0x80 != 0 || (c.state != StateEstablished && !(c.state == StateClosing && c.mp != nil)) {
			return nil
		}
		if c.cfg.Role == Client && c.mp == nil && (c.paths.candidate == nil || c.paths.candidate.path != path) {
			return nil
		}
		if c.cfg.Role == Server && c.cfg.TransportParameters.DisableActiveMigration && c.paths.active.Remote.Addr() != path.Remote.Addr() && !isPreferred(c.cfg.TransportParameters, path.Local) {
			return nil
		}
	}
	c.paths.incoming, c.paths.datagramSize, c.paths.ecn = path, len(datagram), ecn&3
	if c.handleStatelessResetFromLocked(datagram, path) {
		return nil
	}
	if c.cfg.Role == Server && path == c.paths.active {
		c.bytesReceived += uint64(len(datagram))
	}
	for len(datagram) > 0 {
		h, pnOff, err := wire.ParseHeaderView(datagram, len(c.cfg.LocalConnID))
		if err != nil {
			return nil
		}
		n := h.PacketLen
		if n <= 0 || n > len(datagram) {
			return nil
		}
		if !c.acceptsVersionLocked(h) || h.FirstByte&0x40 == 0 {
			datagram = datagram[n:]
			continue
		}
		// A client's original DCID (or the Retry SCID) only routes Initial
		// and early packets. It is not a server-issued CID with sequence 0.
		initialAlias := c.cfg.Role == Server && h.Form == wire.LongHeader &&
			(h.Type == wire.PacketInitial || h.Type == wire.PacketZeroRTT) &&
			equalCID(h.DestConnID, c.cfg.InitialDestinationCID)
		var extra *mpRoute
		if c.mp != nil {
			if h.Form == wire.ShortHeader {
				extra = c.mp.local[string(h.DestConnID)]
			}
			c.mp.incoming, c.mp.dest = extra, bytes.Clone(h.DestConnID)
		}
		if extra != nil {
			if extra.closed || !c.acceptsExtraTupleLocked(extra, path) {
				return nil
			}
		} else if path != c.paths.active && (c.paths.candidate != nil && c.paths.candidate.path != path || c.cfg.Role == Client && c.paths.candidate == nil) {
			return nil
		}
		if extra == nil && c.primaryAbandonedLocked() && (c.mp.primaryReleased || path != c.paths.active) {
			return nil
		}
		if extra == nil && !initialAlias && !c.cids.acceptsLocal(h.DestConnID) {
			return nil
		}
		// A server that declines 0-RTT has no early read keys. Such packets
		// are not connection errors: discard them and let QUIC loss recovery
		// or the client's 1-RTT fallback deliver the stream data. This can
		// also occur when the coalesced Initial did not contain the complete
		// ClientHello needed to decide whether to accept early data.
		if c.cfg.Role == Server && h.Type == wire.PacketZeroRTT && c.keysRead[tlsquic.LevelEarly] == nil {
			datagram = datagram[n:]
			continue
		}
		// QUIC packets protected at a not-yet-installed encryption level can
		// arrive before the corresponding CRYPTO packet due to UDP reordering.
		// Drop them; the sender's loss recovery will retransmit their frames.
		if _, _, _, ok := c.readKeyFor(h); !ok {
			datagram = datagram[n:]
			continue
		}
		packet := datagram[:n]
		if h.Form == wire.LongHeader {
			packet = append(c.rxPacket[:0], packet...)
			if cap(packet) <= 4096 {
				c.rxPacket = packet
			}
		}
		if err := c.receivePacketLocked(h, pnOff, packet); err != nil {
			if errors.Is(err, ErrDiscardPacket) {
				datagram = datagram[n:]
				continue
			}
			protocolErr := fmt.Errorf("transport: receive packet type=%d length=%d: %w", h.Type, n, err)
			code := errorCode(err)
			c.initiateTransportCloseLocked(code, 0, protocolErr.Error())
			_ = c.flushLocked()
			return nil
		}
		if c.state == StateClosing {
			c.maybeResendCloseLocked(time.Now())
		}
		// A coalesced Initial followed by 0-RTT must let TLS process the
		// ClientHello and install the early read secret before opening the
		// following packet. Pump after each packet while retaining one final
		// flush for the whole UDP datagram. After confirmation only new
		// contiguous CRYPTO input can have queued more TLS events.
		if c.state < StateClosing && (!c.handshakeConfirmed || c.tlsInput) {
			if err := c.pumpTLSLocked(); err != nil {
				protocolErr := fmt.Errorf("transport: TLS processing after packet type=%d: %w", h.Type, err)
				c.initiateTransportCloseLocked(errorCode(err), 0, protocolErr.Error())
				_ = c.flushLocked()
				return nil
			}
		}
		if c.state == StateDraining {
			return nil
		}
		datagram = datagram[n:]
	}
	if batch && c.state == StateEstablished && c.handshakeConfirmed {
		// RunDue wakes blocked writers once the batch has returned queue credit.
		return nil
	}
	if err := c.flushLocked(); err != nil {
		c.initiateTransportCloseLocked(transportErrInternalError, 0, fmt.Sprintf("transport: datagram flush: %v", err))
		return nil
	}
	c.signalActivityLocked()
	return nil
}

// OnTimer advances loss detection, PTO probing, and time-based congestion
// state. UDP endpoints should call it periodically even when no packet arrives.
func (c *Connection) OnTimer(now time.Time) error {
	c.mu.Lock()
	c.driving = true
	defer c.mu.Unlock()
	defer func() { c.driving = false }()
	if c.state == StateClosed {
		return nil
	}
	if c.state == StateDraining {
		if !now.Before(c.closeDeadline) {
			c.finishClosedLocked()
		}
		return nil
	}
	if c.state == StateClosing {
		if !now.Before(c.closeDeadline) {
			c.finishClosedLocked()
			return nil
		}
		c.maybeResendCloseLocked(now)
		if err := c.flushLocked(); err != nil {
			// Keep the connection in closing even if this transmission fails;
			// another timer tick can retry before the 3-PTO deadline.
			return nil
		}
		c.signalActivityLocked()
		return nil
	}
	if c.state == StateHandshaking && !c.handshakeDeadline.IsZero() && !now.Before(c.handshakeDeadline) {
		c.expireLocked(ErrHandshakeTimeout)
		return nil
	}
	if at := c.idleDeadlineLocked(); !at.IsZero() && !now.Before(at) {
		c.expireLocked(ErrIdleTimeout)
		return nil
	}
	if err := c.probePathLocked(now); err != nil {
		return err
	}
	if !c.earlyDiscardAt.IsZero() && !now.Before(c.earlyDiscardAt) {
		c.discardLevelLocked(tlsquic.LevelEarly)
		c.earlyDiscardAt = time.Time{}
	}
	for i := range c.spaces {
		if !now.Before(c.spaces[i].ackDue) {
			c.spaces[i].ackDue = time.Time{}
		}
	}
	if err := c.tickMultipathLocked(now); err != nil {
		return err
	}
	c.recovery.TickCongestion(now)
	c.keyUpdate.expirePrevious(now)
	if selected, at := c.recovery.LossAlarm(); !c.primaryAbandonedLocked() && !at.IsZero() && !now.Before(at) {
		space := int(selected)
		lost, probe := c.recovery.OnLossDetectionTimeout(recovery.Space(space), now)
		if c.bulk != nil && (probe || len(lost) > 0) {
			*c.bulk = bulkWindow{}
		}
		if space == 2 && c.cfg.DiscoverMTU {
			for _, p := range lost {
				c.mtuResult(p, false)
			}
			c.checkBlackHole()
		}
		for _, packet := range lost {
			if packet.MTUProbe {
				continue
			}
			c.stats.LostPackets++
			if c.trace != nil {
				c.trace.Packet("recovery:packet_lost", lostPacketType(space, packet), packet.Number, 0, packet.Bytes)
			}
			c.requeueLocked(space, packet.Frames.Values())
		}
		if probe {
			if err := c.sendPTOProbeLocked(space); err != nil && !errors.Is(err, errAmplificationBlocked) {
				return err
			}
		}
	}
	if at := c.keepAliveDeadlineLocked(); !at.IsZero() && !now.Before(at) {
		c.queueAppLocked(wire.PingFrame{})
		c.stats.KeepAliveProbes++
	}
	if err := c.flushLocked(); err != nil {
		c.initiateTransportCloseLocked(transportErrInternalError, 0, fmt.Sprintf("transport: timer flush: %v", err))
		_ = c.flushLocked()
		return nil
	}
	c.signalActivityLocked()
	return nil
}

func (c *Connection) receivePacketLocked(h wire.Header, pnOff int, p []byte) error {
	level, space, keys, ok := c.readKeyFor(h)
	if !ok {
		return ErrDiscardPacket
	}
	var pn uint64
	var payload []byte
	var err error
	if h.Form == wire.ShortHeader {
		pn, payload, err = c.openApplicationPacketLocked(p, pnOff)
	} else {
		if pnOff+20 > len(p) {
			return ErrDiscardPacket
		}
		if h.Type == wire.PacketInitial && h.Version != c.cfg.Version {
			if c.cfg.Role == Server {
				keys = c.originalInitialRead
			} else {
				_, keys, err = packetprotection.InitialSecretsForVersion(c.cfg.InitialDestinationCID, packetprotection.Version(h.Version))
				if err != nil {
					return ErrDiscardPacket
				}
			}
		}
		pnLen, trunc, e := keys.UnprotectHeader(p, pnOff, true)
		if e != nil {
			return fmt.Errorf("%w: %v", ErrDiscardPacket, e)
		}
		pn, e = packetprotection.ReconstructPacketNumber(trunc, pnLen, c.spaces[space].largest)
		if e != nil {
			return fmt.Errorf("%w: %v", ErrDiscardPacket, e)
		}
		start, end := pnOff+pnLen, h.PacketLen
		if start > end {
			return ErrDiscardPacket
		}
		payload, err = keys.Open(pn, p[:start], p[start:end])
		if err != nil {
			return c.failedOpenLocked(keys)
		}
	}
	if err != nil {
		return err
	}
	if (h.Form == wire.LongHeader && p[0]&0x0c != 0) || (h.Form == wire.ShortHeader && c.trialHeader[0]&0x18 != 0) || len(payload) == 0 {
		return errors.New("transport: invalid reserved bits or empty protected packet")
	}
	if c.cfg.Role == Client && h.Type == wire.PacketInitial && len(h.Token) > 0 {
		return ErrDiscardPacket
	}
	frames, err := c.decoded.Parse(payload)
	defer c.decoded.Release()
	if err != nil {
		if c.state == StateClosing {
			return nil
		}
		return err
	}
	if c.state == StateClosing {
		// In closing, do not process application or transport frames and do
		// not generate ACKs. A peer CONNECTION_CLOSE moves this endpoint to
		// draining; every other authenticated packet can only trigger the
		// rate-limited retransmission of our cached close frame.
		for _, frame := range frames {
			if closeFrame, ok := frame.(wire.ConnectionCloseFrame); ok {
				return c.handleFrameLocked(level, space, closeFrame)
			}
		}
		return nil
	}
	if h.Form == wire.LongHeader {
		if c.peerInitialSourceCID == nil {
			// The first authenticated long header establishes peer CID 0. A
			// non-nil empty slice distinguishes selection of a zero-length ID.
			c.peerInitialSourceCID = append([]byte{}, h.SrcConnID...)
			c.cfg.PeerConnID = append([]byte(nil), h.SrcConnID...)
			delete(c.cids.peerByCID, string(c.cids.peer[0].cid))
			c.cids.peer[0] = cidEntry{cid: c.peerInitialSourceCID}
			c.cids.peerByCID[string(h.SrcConnID)] = 0
		} else if !equalCID(c.peerInitialSourceCID, h.SrcConnID) {
			return ErrDiscardPacket
		}
	}
	if c.cfg.Role == Client && h.Type == wire.PacketInitial {
		if h.Version != c.cfg.Version {
			if err := c.switchVersionLocked(h.Version); err != nil {
				return err
			}
		}
		for _, f := range frames {
			if _, ok := f.(wire.CryptoFrame); ok {
				c.versionDecided = true
			}
		}
	}
	receivedAt := time.Now()
	ps := &c.spaces[space]
	var route *mpRoute
	if c.mp != nil && c.mp.incoming != nil {
		route = c.mp.incoming
		ps = &route.pn
	}
	reordered := int64(pn) != ps.largest+1
	if !ps.record(pn, receivedAt) {
		if pn >= ps.floor && len(ps.ranges) > 0 && slices.ContainsFunc(frames, ackElicits) {
			ps.scheduleAck(receivedAt, true, 0)
		}
		return nil
	}
	c.stats.PacketsReceived++
	if c.trace != nil {
		c.trace.Packet("transport:packet_received", qlogType(level), pn, qlogPath(route), len(p))
	}
	c.stats.BytesReceived += uint64(len(p))
	c.lastPacketReceived = receivedAt
	c.firstSendAfterReceive = time.Time{}
	if route != nil {
		if err := c.observeExtraLocked(route, pn, frames); err != nil {
			return err
		}
	} else if level == tlsquic.LevelApplication && !c.primaryAbandonedLocked() {
		if err := c.observePathLocked(pn, frames); err != nil {
			return err
		}
	}
	switch c.paths.ecn {
	case 1:
		ps.ecn.ECT1++
	case 2:
		ps.ecn.ECT0++
	case 3:
		ps.ecn.CE++
	}
	if c.cfg.Role == Server && level == tlsquic.LevelHandshake {
		c.addressValidated = true
		c.discardLevelLocked(tlsquic.LevelInitial)
	}
	ackEliciting, streamEnd := false, false
	for _, f := range frames {
		switch data := f.(type) {
		case *wire.StreamFrame:
			streamEnd = streamEnd || data.Fin
		case wire.StreamFrame:
			streamEnd = streamEnd || data.Fin
		}
		if ackElicits(f) {
			ackEliciting = true
		}
		if retire, ok := f.(wire.RetireConnectionIDFrame); ok {
			if seq, exists := c.cids.localByCID[string(h.DestConnID)]; exists && seq == retire.Sequence {
				return errors.New("transport: RETIRE_CONNECTION_ID targets the containing packet's destination CID")
			}
		}
		// Only a single STREAM can consume the packet storage. The decoder
		// drops references without reading the payload after this point.
		var frameErr error
		if sf, ok := f.(*wire.StreamFrame); ok && len(frames) == 1 && level == tlsquic.LevelApplication && c.cfg.Role == Client {
			frameErr = c.acceptStreamFrameLocked(level, *sf, &c.opened[0], len(payload)-len(sf.Data))
		} else {
			frameErr = c.handleFrameLocked(level, space, f)
		}
		if frameErr != nil {
			return frameErr
		}
		if c.state >= StateClosing {
			return nil
		}
	}
	if ackEliciting {
		ps.scheduleAck(c.lastPacketReceived, space != 2 || reordered || c.paths.ecn == 3, c.ackDelay(streamEnd))
	}
	if route != nil {
		return c.probeExtraLocked(route, time.Now())
	}
	return c.finishPathLocked()
}

func (c *Connection) handleStreamFrameLocked(level tlsquic.EncryptionLevel, x wire.StreamFrame) error {
	return c.acceptStreamFrameLocked(level, x, nil, 0)
}

func (c *Connection) acceptStreamFrameLocked(level tlsquic.EncryptionLevel, x wire.StreamFrame, scratch *[]byte, start int) error {
	if level != tlsquic.LevelEarly && level != tlsquic.LevelApplication {
		return errors.New("transport: STREAM is forbidden at Initial/Handshake")
	}
	if c.retiredStreams.contains(x.StreamID) {
		if final, closed := c.retiredStreams.finalSize(x.StreamID); closed {
			return c.validateClosedStreamFrameLocked(x.StreamID, final, x.Offset, uint64(len(x.Data)), x.Fin)
		}
		return nil
	}
	st, err := c.getOrOpenPeerReceiveStreamLocked(x.StreamID)
	if err != nil {
		return err
	}
	if level == tlsquic.LevelEarly {
		st.MarkEarlyData()
	}
	var receivedAt time.Time
	if c.cfg.StreamTrace != nil {
		receivedAt = time.Now()
	}
	if err := st.ReceivePacket(x.Offset, x.Data, x.Fin, scratch, start); err != nil {
		if errors.Is(err, streams.ErrStreamReset) {
			return nil
		}
		return err
	}
	if c.cfg.StreamTrace != nil {
		c.cfg.StreamTrace(StreamEvent{Kind: StreamReceived, Conn: c, StreamID: x.StreamID, At: receivedAt, LockWait: c.receiveLockWait})
		c.receiveLockWait = 0 // charge once per UDP input
	}
	// Receiving bytes does not return credit until the application
	// consumes them. A canceled read discards incoming bytes immediately.
	if st.ReadEnded() {
		c.extendReceiveCreditLocked(st)
		c.maybeReapStreamLocked(x.StreamID, st)
	}
	if level == tlsquic.LevelEarly {
		c.acceptedEarly = true
	}
	return nil
}

func (c *Connection) handleFrameLocked(level tlsquic.EncryptionLevel, space int, f wire.Frame) error {
	switch x := f.(type) {
	case wire.PaddingFrame:
		return nil
	case wire.PingFrame:
		return nil
	case *wire.AckFrame:
		return c.handleAckLocked(level, space, *x, nil)
	case wire.AckFrame:
		return c.handleAckLocked(level, space, x, nil)
	case wire.PathAckFrame, wire.PathNewConnectionIDFrame, wire.PathRetireConnectionIDFrame, wire.PathAbandonFrame, wire.PathStatusFrame, wire.MaxPathIDFrame, wire.PathsBlockedFrame, wire.PathCIDsBlockedFrame:
		return c.handleMultiFrameLocked(level, f)
	case wire.CryptoFrame:
		if level == tlsquic.LevelEarly {
			return errors.New("transport: CRYPTO is forbidden in 0-RTT")
		}
		b, err := c.reassembleCrypto(level, x.Offset, x.Data)
		if err != nil {
			return err
		}
		if len(b) > 0 {
			c.tlsInput = true
			return c.tls.HandleCrypto(level, b)
		}
		return nil
	case *wire.StreamFrame:
		return c.handleStreamFrameLocked(level, *x)
	case wire.StreamFrame:
		return c.handleStreamFrameLocked(level, x)
	case wire.NewTokenFrame:
		if c.cfg.Role != Client || level != tlsquic.LevelApplication {
			return errors.New("transport: invalid NEW_TOKEN sender or encryption level")
		}
		c.newToken = append(c.newToken[:0], x.Token...)
		if c.cfg.OnNewToken != nil {
			c.cfg.OnNewToken(bytes.Clone(x.Token))
		}
		return nil
	case wire.PathChallengeFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: PATH_CHALLENGE before application data")
		}
		if c.mp != nil && c.mp.incoming != nil {
			return c.respondExtraLocked(c.mp.incoming, x.Data)
		}
		return c.respondOnPathLocked(x.Data)
	case wire.PathResponseFrame:
		if level != tlsquic.LevelApplication {
			return errors.New("transport: invalid PATH_RESPONSE encryption level")
		}
		return c.matchPathResponseLocked(x.Data)
	case wire.DatagramFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: DATAGRAM requires application data keys")
		}
		if c.cfg.TransportParameters.MaxDatagramFrameSize == 0 {
			return errors.New("transport: peer sent DATAGRAM without local support")
		}
		encoded, err := x.AppendTo(nil)
		if err != nil {
			return err
		}
		if uint64(len(encoded)) > c.cfg.TransportParameters.MaxDatagramFrameSize {
			return errors.New("transport: DATAGRAM exceeds advertised maximum frame size")
		}
		data := append([]byte(nil), x.Data...)
		select {
		case c.datagrams <- data:
		default: // DATAGRAM is unreliable; drop when the application queue is full.
			c.stats.DatagramsDropped++
		}
		return nil
	case wire.ResetStreamFrame:
		return c.receiveResetLocked(level, x.StreamID, x.ErrorCode, x.FinalSize, 0)
	case wire.ResetStreamAtFrame:
		if !c.cfg.TransportParameters.ResetStreamAt {
			return errors.New("transport: RESET_STREAM_AT without support")
		}
		return c.receiveResetLocked(level, x.StreamID, x.ErrorCode, x.FinalSize, x.ReliableSize)
	case wire.StopSendingFrame:
		if level != tlsquic.LevelEarly && level != tlsquic.LevelApplication {
			return errors.New("transport: STOP_SENDING is forbidden at Initial/Handshake")
		}
		_, canWrite := streamDirections(c.cfg.Role, x.StreamID)
		if !canWrite {
			return errStreamState
		}
		if c.retiredStreams.contains(x.StreamID) {
			return nil
		}
		st, err := c.getOrOpenControlStreamLocked(x.StreamID)
		if err != nil {
			return err
		}
		if _, alreadyStopped := st.StopCode(); alreadyStopped {
			return nil
		}
		if err := st.StopSending(x.ErrorCode); err != nil {
			return fmt.Errorf("transport: STOP_SENDING on a stream without a send direction: %w", err)
		}
		return c.resetSendLocked(st, x.ErrorCode, nil)
	case wire.MaxDataFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: MAX_DATA outside application data")
		}
		c.streamManager.UpdateSendLimits(x.Maximum, 0)
		return nil
	case wire.MaxStreamDataFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: MAX_STREAM_DATA outside application data")
		}
		_, canWrite := streamDirections(c.cfg.Role, x.StreamID)
		if !canWrite {
			return errStreamState
		}
		if c.retiredStreams.contains(x.StreamID) {
			return nil
		}
		_, err := c.getOrOpenControlStreamLocked(x.StreamID)
		if err != nil {
			return err
		}
		c.streamManager.UpdateSendStreamLimit(x.StreamID, x.Maximum)
		return nil
	case wire.MaxStreamsFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: MAX_STREAMS outside application data")
		}
		if x.Maximum > 1<<60 {
			return wire.ErrMalformed
		}
		c.grantStreamsLocked(!x.Bidirectional, x.Maximum)
		return nil
	case wire.DataBlockedFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: DATA_BLOCKED outside application data")
		}
		limit, _, _ := c.streamManager.ReceiveUsage()
		if x.Limit > limit {
			return errors.New("transport: DATA_BLOCKED exceeds the connection flow-control limit")
		}
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxDataFrame{Maximum: limit}})
		return nil
	case wire.StreamDataBlockedFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: STREAM_DATA_BLOCKED outside application data")
		}
		if read, _ := streamDirections(c.cfg.Role, x.StreamID); !read {
			return errStreamState
		}
		if c.retiredStreams.contains(x.StreamID) {
			return nil
		}
		_, err := c.getOrOpenControlStreamLocked(x.StreamID)
		if err != nil {
			return err
		}
		limit := c.streamManager.ReceiveStreamLimit(x.StreamID)
		if x.Limit > limit {
			return errors.New("transport: STREAM_DATA_BLOCKED exceeds the stream flow-control limit")
		}
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxStreamDataFrame{StreamID: x.StreamID, Maximum: limit}})
		return nil
	case wire.StreamsBlockedFrame:
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: STREAMS_BLOCKED outside application data")
		}
		if x.Limit > 1<<60 {
			return wire.ErrMalformed
		}
		limit := c.localMaxStreamsBidi
		if !x.Bidirectional {
			limit = c.localMaxStreamsUni
		}
		if x.Limit > limit {
			return errors.New("transport: STREAMS_BLOCKED exceeds the advertised stream count")
		}
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxStreamsFrame{Bidirectional: x.Bidirectional, Maximum: limit}})
		return nil
	case wire.ConnectionCloseFrame:
		if x.Application {
			if level != tlsquic.LevelEarly && level != tlsquic.LevelApplication {
				return errors.New("transport: application CONNECTION_CLOSE is forbidden at Initial/Handshake")
			}
		}
		c.enterDrainingLocked(time.Now())
		c.closeErr = &ConnectionCloseError{Remote: true, Application: x.Application, Code: x.ErrorCode, FrameType: x.OffendingFrameType, Reason: string(x.Reason)}
		c.pending = nil
		c.signalActivityLocked()
		return nil
	case wire.HandshakeDoneFrame:
		if c.cfg.Role != Client || level != tlsquic.LevelApplication {
			return errors.New("transport: HANDSHAKE_DONE is only valid for a client at 1-RTT")
		}
		c.state = StateEstablished
		c.signalHandshakeLocked()
		c.handshakeConfirmed = true
		c.recovery.SetHandshakeConfirmed()
		c.recovery.SetPeerAddressValidated()
		c.discardLevelLocked(tlsquic.LevelHandshake)
		if err := c.issueReplacementCIDLocked(); err != nil {
			return err
		}
		return nil
	case wire.NewConnectionIDFrame:
		if c.primaryAbandonedLocked() {
			return nil
		}
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: NEW_CONNECTION_ID is forbidden at Initial/Handshake")
		}
		if err := c.checkPeerPathCIDLocked(nil, x.ConnectionID, x.StatelessResetToken); err != nil {
			return err
		}
		oldSequence := c.cids.peerCurrent
		cid, retire, err := c.cids.receiveNewPeer(x)
		if err != nil {
			return err
		}
		c.cfg.PeerConnID = cid
		if v := c.paths.candidate; v != nil && (c.cids.peer[v.seq].retired || v.seq == c.cids.peerCurrent && v.seq != oldSequence) {
			c.abandonPathLocked()
		}
		for _, seq := range retire {
			c.queueRetirementLocked(seq)
		}
		return nil
	case wire.RetireConnectionIDFrame:
		if c.primaryAbandonedLocked() {
			return nil
		}
		if level != tlsquic.LevelApplication && level != tlsquic.LevelEarly {
			return errors.New("transport: RETIRE_CONNECTION_ID requires application data keys")
		}
		cid, changed, err := c.cids.retireLocal(x.Sequence)
		if err != nil {
			return err
		}
		if changed && c.cfg.OnLocalCID != nil {
			c.cfg.OnLocalCID(cid, false)
		}
		if changed {
			c.cfg.LocalConnID = c.cids.currentLocalCID()
			if err := c.issueReplacementCIDLocked(); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("transport: frame %T (type %#x) is not implemented by the current connection core", f, f.FrameType())
	}
}

func (c *Connection) pumpTLSLocked() error {
	for i := 0; i < 256; i++ {
		e := c.tls.NextEvent()
		switch e.Kind {
		case tlsquic.NoEvent:
			c.tlsInput = false
			return nil
		case tlsquic.ReadKeys:
			if e.Err != nil {
				return e.Err
			}
			c.keysRead[e.Level] = e.Keys
			if e.Keys.CipherSuite() == packetprotection.TLSChaCha20Poly1305SHA256 {
				c.chachaUsed = true
			}
			if e.Level == tlsquic.LevelApplication {
				if err := c.keyUpdate.setRead(e.Keys); err != nil {
					return err
				}
			}
		case tlsquic.WriteKeys:
			if e.Err != nil {
				return e.Err
			}
			c.keysWrite[e.Level] = e.Keys
			c.sealed[e.Level] = 0
			if e.Level == tlsquic.LevelApplication {
				c.keyUpdate.setWrite(e.Keys)
				if c.cfg.Role == Client {
					c.discardLevelLocked(tlsquic.LevelEarly)
				}
			}
			if e.Level == tlsquic.LevelEarly && c.cfg.Role == Client {
				if err := c.sendEarlyRequestsLocked(); err != nil {
					return err
				}
			}
		case tlsquic.WriteCrypto:
			if c.cfg.Role == Client && e.Level == tlsquic.LevelInitial {
				c.clientHello = append(c.clientHello, e.Data...)
			}
			o := c.cryptoWrite[e.Level]
			c.cryptoWrite[e.Level] += uint64(len(e.Data))
			// TLS messages can be larger than one UDP datagram (notably a
			// certificate flight). Split the contiguous CRYPTO stream into
			// independently retransmittable frames sized to leave room for the
			// QUIC header, frame metadata, and AEAD tag.
			chunkSize := min(c.cfg.MaxDatagramSize, 1200) - 300

			if e.Level == tlsquic.LevelInitial {
				chunkSize = min(chunkSize, 1100-len(c.cfg.InitialToken))
				if chunkSize < 1 {
					return errors.New("transport: Initial token leaves no room for CRYPTO")
				}
			}
			for len(e.Data) > 0 {
				n := len(e.Data)
				if n > chunkSize {
					n = chunkSize
				}
				chunk := append([]byte(nil), e.Data[:n]...)
				c.pending = append(c.pending, queuedFrame{level: e.Level, frame: wire.CryptoFrame{Offset: o, Data: chunk}})
				o += uint64(n)
				e.Data = e.Data[n:]
			}
		case tlsquic.PeerTransportParameters:
			sender := ClientParameters
			if c.cfg.Role == Client {
				sender = ServerParameters
			}
			p, err := ParseTransportParameters(e.Data, sender)
			if err != nil {
				return err
			}
			if p.HasInitialMaxPathID && (len(c.cfg.LocalConnID) == 0 || len(c.cfg.PeerConnID) == 0) {
				return errors.New("transport: multipath requires nonzero CIDs")
			}
			if err := c.processVersionLocked(p.VersionInformation); err != nil {
				return err
			}
			if !equalCID(p.InitialSourceCID, c.peerInitialSourceCID) {
				return fmt.Errorf("%w: peer initial_source_connection_id does not match its first source CID", ErrTransportParameter)
			}
			originalCID := c.cfg.InitialDestinationCID
			if c.cfg.HasOriginalDestinationCID || len(c.cfg.OriginalDestinationCID) != 0 {
				originalCID = c.cfg.OriginalDestinationCID
			}
			if c.cfg.Role == Client && (!p.HasOriginalDestinationCID || !equalCID(p.OriginalDestinationCID, originalCID)) {
				return fmt.Errorf("%w: server original_destination_connection_id does not match the client's Initial DCID", ErrTransportParameter)
			}
			if c.cfg.Role == Client {
				if c.cfg.HasRetrySourceCID {
					if !p.HasRetrySourceCID || !equalCID(p.RetrySourceCID, c.cfg.RetrySourceCID) {
						return fmt.Errorf("%w: server retry_source_connection_id does not match the Retry SCID", ErrTransportParameter)
					}
				} else if p.HasRetrySourceCID {
					return fmt.Errorf("%w: server sent unexpected retry_source_connection_id", ErrTransportParameter)
				}
			}
			c.authenticatedParams = true
			c.peerTP = p
			if p.MaxUDPPayloadSize < uint64(c.cfg.MaxDatagramSize) {
				c.cfg.MaxDatagramSize = int(p.MaxUDPPayloadSize)
			}
			for i := uint64(0); i < c.openedLocalBidi; i++ {
				c.streamManager.UpdateSendStreamLimit(i*4, p.InitialMaxStreamDataBidiRemote)
			}
			c.recovery.SetMaxAckDelay(time.Duration(p.MaxAckDelay) * time.Millisecond)
			c.hasPeerTP = true
			if err := c.cids.setPeerParameters(p); err != nil {
				return err
			}
			c.peerMaxStreamsBidi = p.InitialMaxStreamsBidi
			c.peerMaxStreamsUni = p.InitialMaxStreamsUni
			c.streamManager.UpdateSendLimits(p.InitialMaxData, 0)
		case tlsquic.TransportParametersRequired:
			if c.cfg.Role != Server || !c.hasPeerTP {
				return ErrTransportParameter
			}
			encoded, err := EncodeTransportParameters(c.cfg.TransportParameters, ServerParameters)
			if err != nil {
				return err
			}
			c.tls.SetTransportParameters(encoded)
		case tlsquic.HandshakeDone:
			// crypto/tls reports peer transport parameters before the reject event.
			// Check for a limit reduction only once the early-data decision is final.
			if c.cfg.Role == Client && c.earlyAttempted && !c.earlyRejected && c.cachedPeerTP != nil && !resumptionTPCompatible(*c.cachedPeerTP, c.peerTP) {
				return fmt.Errorf("%w: accepted 0-RTT with reduced limits", ErrTransportParameter)
			}
			c.handshakeDeadline = time.Time{}
			c.state = StateEstablished
			c.signalHandshakeLocked()
			if err := c.startMultipathLocked(); err != nil {
				return err
			}
			if err := c.issueReplacementCIDLocked(); err != nil {
				return err
			}
			if c.cfg.Role == Server && !c.handshakeDoneSent {
				c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.HandshakeDoneFrame{}})
				c.handshakeDoneSent = true
				c.handshakeConfirmed = true
				c.recovery.SetHandshakeConfirmed()
				c.recovery.SetPeerAddressValidated()
				c.discardLevelLocked(tlsquic.LevelHandshake)
				c.earlyDiscardAt = time.Now().Add(multiplyDuration(c.currentPTO(), 3))
				if len(c.cfg.NewToken) > 0 {
					c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.NewTokenFrame{Token: bytes.Clone(c.cfg.NewToken)}})
				}
				if err := c.sendSessionTicketLocked(); err != nil {
					return err
				}
			}
			if c.cfg.Role == Client {
				c.earlyFrames = nil
				if c.earlyIndex == c.earlyCount {
					c.earlyRequests = nil
				}
			}
		case tlsquic.RejectedEarlyData:
			c.recovery.RejectEarlyData()
			// No public stream can be opened before the handshake completes. Remove
			// the speculative send credit and rebuild the submitted streams under
			// the authenticated limits, even when the new limits are lower.
			c.pending = slices.DeleteFunc(c.pending, func(q queuedFrame) bool { return q.level == tlsquic.LevelEarly })
			c.discardLevelLocked(tlsquic.LevelEarly)
			c.earlyRejected = true
			c.earlyFrames = nil
			c.earlyIndex = 0
			c.openedLocalBidi, c.nextLocalBidiID = 0, 0
			c.streamManager = streams.NewManager(c.cfg.Streams)
			if c.hasPeerTP && c.authenticatedParams {
				c.streamManager.UpdateSendLimits(c.peerTP.InitialMaxData, 0)
			}
		case tlsquic.ResumeSession:
			if e.SessionState == nil {
				return errors.New("transport: TLS resumed a nil session")
			}
			if c.cfg.Role == Server {
				previousTP, hasTP := cachedServerTransportParameters(e.SessionState.Extra)
				accept := c.cfg.Enable0RTT && e.SessionState.EarlyData && c.cfg.AcceptEarlyData != nil && hasTP &&
					resumptionTPCompatible(previousTP, c.cfg.TransportParameters) && c.cfg.AcceptEarlyData(e.SessionState)
				if !accept {
					e.SessionState.EarlyData = false
				}
			} else {
				if c.cfg.Enable0RTT && len(c.earlyRequests) != 0 {
					if peerTP, ok := cachedServerTransportParameters(e.SessionState.Extra); ok {
						c.peerTP = peerTP
						cached := peerTP
						c.cachedPeerTP = &cached
						c.hasPeerTP = true
						c.peerMaxStreamsBidi = peerTP.InitialMaxStreamsBidi
						c.peerMaxStreamsUni = peerTP.InitialMaxStreamsUni
						if e.SessionState.EarlyData {
							c.streamManager.UpdateSendLimits(peerTP.InitialMaxData, 0)
						}
					} else {
						e.SessionState.EarlyData = false
					}
				}
				if c.keysWrite[tlsquic.LevelEarly] != nil {
					if err := c.sendEarlyRequestsLocked(); err != nil {
						return err
					}
				}
			}
		case tlsquic.StoreSession:
			// crypto/tls exposes ticket Extra to the client-side QUIC session
			// event without the server's application metadata. Preserve the
			// peer's transport limits in the local ticket so a resumed client can
			// safely size 0-RTT streams and validate the server's accepted limits.
			if c.cfg.Role == Client && c.hasPeerTP {
				encoded, err := EncodeTransportParameters(c.peerTP, ServerParameters)
				if err != nil {
					return err
				}
				extra := append([]byte(sessionTransportParametersExtra), encoded...)
				e.SessionState.Extra = append(e.SessionState.Extra, extra)
			}
			if err := c.tls.StoreSession(e.SessionState); err != nil {
				return err
			}
		case tlsquic.TLSFailure:
			if e.Err != nil {
				return e.Err
			}
			return errors.New("transport: TLS handshake failed")
		default:
			return errors.New("transport: unknown TLS event")
		}
	}
	return errors.New("transport: TLS event loop limit exceeded")
}

func (c *Connection) sendSessionTicketLocked() error {
	if c.cfg.Role != Server || c.cfg.TLSConfig.SessionTicketsDisabled {
		return nil
	}
	encoded, err := EncodeTransportParameters(c.cfg.TransportParameters, ServerParameters)
	if err != nil {
		return err
	}
	extra := append([]byte(sessionTransportParametersExtra), encoded...)
	allowEarly := c.cfg.Enable0RTT && c.cfg.AcceptEarlyData != nil
	return c.tls.SendSessionTicket(allowEarly, [][]byte{extra})
}

func cachedServerTransportParameters(extra [][]byte) (TransportParameters, bool) {
	for _, value := range extra {
		if !bytes.HasPrefix(value, []byte(sessionTransportParametersExtra)) {
			continue
		}
		p, err := ParseTransportParameters(value[len(sessionTransportParametersExtra):], ServerParameters)
		if err == nil {
			p.HasInitialMaxPathID = false
			p.InitialMaxPathID = 0
			return p, true
		}
	}
	return TransportParameters{}, false
}

func resumptionTPCompatible(previous, current TransportParameters) bool {
	return defaultValue(current.ActiveConnectionIDLimit, 2) >= defaultValue(previous.ActiveConnectionIDLimit, 2) && current.InitialMaxData >= previous.InitialMaxData &&
		current.InitialMaxStreamDataBidiLocal >= previous.InitialMaxStreamDataBidiLocal &&
		current.InitialMaxStreamDataBidiRemote >= previous.InitialMaxStreamDataBidiRemote &&
		current.InitialMaxStreamDataUni >= previous.InitialMaxStreamDataUni &&
		current.InitialMaxStreamsBidi >= previous.InitialMaxStreamsBidi &&
		current.InitialMaxStreamsUni >= previous.InitialMaxStreamsUni &&
		(!previous.ResetStreamAt || current.ResetStreamAt) &&
		current.MaxDatagramFrameSize >= previous.MaxDatagramFrameSize
}

func (c *Connection) openEarlyBidiStreamLocked() (*streams.Stream, error) {
	if c.openedLocalBidi >= c.peerMaxStreamsBidi {
		return nil, ErrPeerStreamLimit
	}
	id := c.nextLocalBidiID
	c.nextLocalBidiID += 4
	c.openedLocalBidi++
	st, err := c.streamManager.Open(id, true, true)
	if err != nil {
		return nil, err
	}
	c.streamManager.UpdateSendStreamLimit(id, c.peerTP.InitialMaxStreamDataBidiRemote)
	c.streamManager.ExtendReceiveStreamLimit(id, c.cfg.TransportParameters.InitialMaxStreamDataBidiLocal)
	return st, nil
}

func (c *Connection) sendEarlyRequestsLocked() error {
	if !c.cfg.Enable0RTT || !c.hasPeerTP || c.earlyRejected || len(c.earlyRequests) == 0 {
		return nil
	}
	return c.queueSubmittedLocked(tlsquic.LevelEarly)
}

func (c *Connection) flushLocked() error {
	if c.writes.Enabled() {
		c.drainWritesLocked()
	}
	return c.flushDrainedLocked()
}

// Both the worker and an idle writer enter the same packetizer after
// detaching exactly one ready list. Never pull a second list into a turn.
func (c *Connection) flushDrainedLocked() error {
	c.more = false
	c.pacingDue = time.Time{}
	if c.writes.Enabled() {
		c.writes.UpdateBudget(c.streamPayloadBase())
		c.writes.UpdateLimit(c.writeAheadLimit())
		defer func() { c.writes.SetPending(len(c.pending)) }()
	}
	if !c.driving && len(c.pending) > 0 {
		c.wakeLocked()
	}
	if c.state == StateDraining || c.state == StateClosed {
		c.pending = nil
		return nil
	}
	if c.state == StateEstablished && c.earlyIndex < c.earlyCount {
		if err := c.queueSubmittedLocked(tlsquic.LevelApplication); err != nil {
			return err
		}
	}
	if c.state == StateClosing {
		for i := range c.spaces {
			c.spaces[i].ackPending = false
		}
	}
	if err := c.flushExtraAcksLocked(); err != nil {
		return err
	}
	if err := c.probeMTULocked(); err != nil {
		return err
	}
	combined := c.mp == nil && c.state == StateEstablished && c.handshakeConfirmed && len(c.pending) > 0 && c.pending[0].level == tlsquic.LevelApplication
	if combined {
		if err := c.flushPendingLocked(); err != nil {
			return err
		}
	}
	// ACK-only packets do not consume congestion-window credit and should not
	// wait behind a blocked stream or retransmission packet.
	for s := range c.spaces {
		if c.state == StateClosing {
			break
		}
		if c.spaces[s].ackPending && !time.Now().Before(c.spaces[s].ackDue) {
			lev := spaceLevel(s)
			if c.keysWrite[lev] != nil {
				padInitial := c.cfg.Role == Client && lev == tlsquic.LevelInitial
				ack := c.ackFrameLocked(s)
				var frame wire.Frame = ack
				if c.mp != nil && lev == tlsquic.LevelApplication {
					frame = wire.PathAckFrame{PathID: 0, LargestAcked: ack.LargestAcked, Delay: ack.Delay, Ranges: ack.Ranges, ECN: ack.ECN}
				}
				if err := c.sendFramesLocked(lev, []wire.Frame{frame}, padInitial); err != nil {
					if errors.Is(err, errAmplificationBlocked) || errors.Is(err, errCongestionBlocked) {
						continue
					}
					return err
				}
				c.spaces[s].ackPending = false
			}
		}
	}
	if !combined {
		return c.flushPendingLocked()
	}
	return nil
}

func (c *Connection) sendFramesLocked(level tlsquic.EncryptionLevel, frames []wire.Frame, pad1200 bool) error {
	if c.mp != nil && level == tlsquic.LevelApplication && len(frames) == 1 {
		switch frames[0].(type) {
		case wire.StreamFrame, *flightStream, wire.DatagramFrame:
			return c.sendScheduledLocked(frames[0])
		}
	}
	return c.sendPacketLocked(level, frames, pad1200, c.paths.active, false)
}

func (c *Connection) requeueLocked(space int, frames []any) {
	for _, v := range frames {
		f, ok := v.(wire.Frame)
		if !ok {
			continue
		}
		q := queuedFrame{level: spaceLevel(space), frame: f}
		at := len(c.pending)
		if sf, ok := outgoingStream(f); ok {
			if c.perf != nil {
				c.perf.RetransmitQueuedBytes += uint64(len(sf.Data))
			}
			// Repair a hole before sending more bytes beyond it. Keep
			// control frames and encryption boundaries in order and
			// bound the search even after a large burst of losses.
			for i, first := at-1, max(0, at-maxPending); i >= first; i-- {
				older := c.pending[i]
				stream, ok := outgoingStream(older.frame)
				if !ok || older.level != q.level {
					break
				}
				if stream.StreamID != sf.StreamID {
					continue
				}
				if stream.Offset <= sf.Offset {
					break
				}
				at = i
			}
		}
		c.pending = slices.Insert(c.pending, at, q)
	}
}

func (c *Connection) sendPacketLocked(level tlsquic.EncryptionLevel, frames []wire.Frame, pad1200 bool, path Path, probe bool) error {
	if level == tlsquic.LevelApplication && c.primaryAbandonedLocked() {
		if len(frames) == 1 && !probe && !pad1200 {
			return c.sendScheduledLocked(frames[0])
		}
		r := c.activeRouteLocked()
		if r == nil {
			return multipath.ErrNoPath
		}
		return c.sendOnRouteLocked(level, frames, pad1200, r.path, probe, r)
	}
	return c.sendOnRouteLocked(level, frames, pad1200, path, probe, nil)
}
func (c *Connection) sendOnRouteLocked(level tlsquic.EncryptionLevel, frames []wire.Frame, pad1200 bool, path Path, probe bool, r *mpRoute) error {
	if probe && len(frames) == 1 {
		if sf, ok := outgoingStream(frames[0]); ok {
			sf.Detach()
			frames = []wire.Frame{sf}
		}
	}
	if len(frames) == 1 && (c.frameObsoleteLocked(frames[0]) || c.pathFrameObsoleteLocked(frames[0])) {
		if !probe {
			return nil
		}
		frames = []wire.Frame{wire.PingFrame{}}
	}
	return c.writeRouteLocked(level, frames, pad1200, path, probe, r)
}

// writeRouteLocked requires a live frame list. Callers either validated the
// individual probe above or assembled a checked prefix under the same lock.
func (c *Connection) writeRouteLocked(level tlsquic.EncryptionLevel, frames []wire.Frame, pad1200 bool, path Path, probe bool, r *mpRoute) error {
	if level == tlsquic.LevelEarly && c.cfg.Role != Client {
		return errors.New("transport: only clients can send 0-RTT packets")
	}
	space := levelSpace(level)
	ps, largest, cc, ids := &c.spaces[space], c.largestAcked[space], c.recovery, c.cids
	var pathID uint32
	if r != nil {
		ps, largest, cc, ids = &r.pn, r.largestAcked, r.cc, r.ids
		pathID = uint32(r.id)
	}
	pn := ps.next
	if c.txPlain == nil || c.mtu.confirmed > cap(c.txPlain) {
		c.txPlain = make([]byte, 0, max(packetCapacity, c.mtu.confirmed))
	}
	plain := c.txPlain[:0]
	for i, f := range frames {
		var err error
		// A final, nonempty STREAM in a short packet needs no length.
		// Even one payload byte plus type and ID provides at least three
		// bytes, so sample padding cannot become part of the stream.
		// Edit a copy only. Loss recovery may repack it before another frame.
		if i+1 == len(frames) && level == tlsquic.LevelApplication && !pad1200 {
			if sf, ok := outgoingStream(f); ok && len(sf.Data) > 0 {
				sf.Length = false
				plain, err = sf.AppendTo(plain)
				if err != nil {
					return err
				}
				break
			}
		}
		plain, err = f.AppendTo(plain)
		if err != nil {
			return err
		}
	}
	pnLen := packetNumberLen(pn, largest)
	plainLen := len(plain)
	// Header protection samples 16 bytes beginning four bytes after the
	// packet-number offset. Short ACK-only packets therefore need PADDING even
	// when they carry no other payload.
	if minimum := 4 - pnLen; len(plain) < minimum {
		plain = append(plain, make([]byte, minimum-len(plain))...)
	}
	h := wire.Header{Form: wire.ShortHeader, Type: wire.PacketOneRTT, DestConnID: c.cfg.PeerConnID, PacketNumberLen: pnLen}
	candidate := c.paths.candidate
	if r != nil {
		h.DestConnID = ids.peer[ids.peerCurrent].cid
		candidate = r.probe
		if candidate != nil {
			if candidate.path != path {
				candidate = nil
			} else if r.ready {
				h.DestConnID = ids.peer[candidate.seq].cid
			}
		}
	} else if candidate != nil && candidate.path == path {
		h.DestConnID = c.cids.peer[candidate.seq].cid
	} else {
		candidate = nil
	}
	if level == tlsquic.LevelEarly {
		h.Form = wire.LongHeader
		h.Type = wire.PacketZeroRTT
		h.Version = c.originalVersion
		h.SrcConnID = c.cfg.LocalConnID
	} else if level != tlsquic.LevelApplication {
		h.Form = wire.LongHeader
		h.Version = c.cfg.Version
		h.PacketNumberLen = pnLen
		switch level {
		case tlsquic.LevelInitial:
			h.Type = wire.PacketInitial
		case tlsquic.LevelHandshake:
			h.Type = wire.PacketHandshake
		default:
			return errors.New("transport: unsupported encryption level")
		}
		h.DestConnID = c.cfg.PeerConnID
		h.SrcConnID = c.cfg.LocalConnID
	}
	if h.Form == wire.LongHeader && h.Type == wire.PacketInitial {
		h.Token = c.cfg.InitialToken
	}
	// Iterate the long-header length varint and padding to get the exact UDP size.
	for tries := 0; (h.Form == wire.LongHeader || pad1200) && tries < 4; tries++ {
		cipherLen := len(plain) + 16
		h.Length = uint64(pnLen + cipherLen)
		hb, err := wire.EncodeHeader(h)
		if err != nil {
			return err
		}
		total := len(hb) + pnLen + cipherLen
		if pad1200 && total < 1200 {
			// Padding may itself widen the Length varint.
			extra := 1200 - total
			if h.Form == wire.LongHeader {
				extra -= wire.VarIntLen(h.Length+uint64(extra)) - wire.VarIntLen(h.Length)
			}
			plain = append(plain, make([]byte, extra)...)
			continue
		}
		break
	}
	hb, err := wire.EncodeHeaderInto(c.txHeader[:0], h)
	if err != nil {
		return err
	}
	size := len(hb) + pnLen + len(plain) + 16
	if size > c.packetLimit() && !c.mtu.sending {
		return fmt.Errorf("transport: encryption-level %d packet size %d exceeds configured max datagram size %d", level, size, c.cfg.MaxDatagramSize)
	}
	if candidate != nil && !candidate.local && !candidate.validated && candidate.sent+uint64(size) > 3*candidate.received {
		return errAmplificationBlocked
	}
	if c.cfg.Role == Server && !c.addressValidated {
		budget := c.bytesReceived * 3
		if c.bytesSent+uint64(size) > budget {
			return errAmplificationBlocked
		}
	}
	ackEliciting := false
	hasPadding := len(plain) > plainLen
	var retrans recovery.FrameSet
	var packed []any
	for i, f := range frames {
		if f.FrameType() == 0 {
			hasPadding = true
		}
		if ackElicits(f) {
			ackEliciting = true
			switch f.(type) {
			case wire.DatagramFrame, wire.PingFrame, wire.PathResponseFrame, wire.PathChallengeFrame:
			default:
				// Keep the first obligation on the packet. Only a
				// second one needs storage for a packed suffix.
				if retrans.Empty() {
					retrans = recovery.OneFrame(f)
				} else {
					if packed == nil {
						packed = retrans.Expand(len(frames) - i + 1)
					}
					packed[0] = f
					packed = packed[1:]
				}
			}
		}
	}
	inFlight := ackEliciting || hasPadding

	if !probe && inFlight && !cc.CanSend(size) {
		return errCongestionBlocked
	}
	if !probe && ackEliciting && !cc.NextSendTime().IsZero() && !cc.PacingReady(time.Now()) {
		if t := cc.NextSendTime(); c.pacingDue.IsZero() || t.Before(c.pacingDue) {
			c.pacingDue = t
		}
		return errPacingBlocked
	}
	if err := c.reserveSealLocked(level); err != nil {
		return err
	}
	var packet []byte
	if c.scheduler != nil && size <= largePayload {
		// Header, packet number and sealed payload initialize size bytes.
		packet = packetbuf.OutputTarget(size)[:len(hb)]
	} else {
		packet = make([]byte, len(hb), size)
	}
	copy(packet, hb)
	pnOff := len(packet)
	packet[0] = (packet[0] & 0xfc) | byte(pnLen-1)
	if level == tlsquic.LevelApplication && c.keyUpdate.phase {
		packet[0] |= 0x04
	}
	for i := pnLen - 1; i >= 0; i-- {
		packet = append(packet, byte(pn>>uint(8*i)))
	}
	packet, err = c.keysWrite[level].SealOnPathInto(packet, pathID, pn, packet, plain)
	if err != nil {
		return err
	}

	if err = c.keysWrite[level].ProtectHeader(packet, pnOff, h.Form == wire.LongHeader); err != nil {
		return err
	}
	mark := recovery.NotECT
	if c.cfg.EnableECN && (path == c.paths.active || r != nil && r.ready && path == r.path) && ackEliciting && cc.ECNEnabled() {
		mark = recovery.ECT0
	}
	if level == tlsquic.LevelApplication && inFlight && !probe && !c.mtu.sending && c.scheduler != nil {
		// Only the tail of a drained queue can be application limited. A
		// partially utilized packet batch near cwnd still needs ACK growth.
		consumed := len(frames)
		switch frames[0].(type) {
		case wire.AckFrame, *wire.AckFrame:
			consumed--
		}
		cc.SetAppLimited(len(c.pending) <= consumed && cc.BytesInFlight()+size < cc.Congestion.Window/2)
	}
	sentAt := time.Now()
	if err := cc.OnPacketSent(recovery.Space(space), recovery.SentPacket{Early: level == tlsquic.LevelEarly, MTUProbe: c.mtu.sending, ECN: mark, Number: pn, SentAt: sentAt, Bytes: len(packet), AckEliciting: ackEliciting, InFlight: inFlight, Retransmittable: !retrans.Empty(), Frames: retrans}); err != nil {
		return err
	}
	ps.next++
	if ackEliciting && c.firstSendAfterReceive.IsZero() {
		c.firstSendAfterReceive = sentAt
	}
	if level == tlsquic.LevelApplication {
		if r == nil {
			c.keyUpdate.noteWritePacket(pn)
		} else {
			r.sent++
			c.keyUpdate.notePathWrite(r.id, pn)
		}
		for _, frame := range frames {
			if ack, ok := frame.(wire.PathAckFrame); ok && c.keyUpdate.responsePath == ack.PathID {
				c.keyUpdate.noteAckPacketSent(ack.Ranges)
			}
			if ack, ok := outgoingAck(frame); ok && c.keyUpdate.responsePath == 0 {
				c.keyUpdate.noteAckPacketSent(ack.Ranges)
				if c.mp == nil && len(ack.Ranges) > 1 {
					ps.sentFeedback(pn, ack.LargestAcked)
				}
			}
		}
	}
	if ids != nil {
		ids.noteSent(h.DestConnID, c.cfg.OnPeerResetToken)
	}
	if len(c.out) == 0 {
		if c.out == nil {
			c.startBatchLocked()
		}
		c.wakeLocked()
	}
	c.out = append(c.out, OutboundDatagram{Path: path, Data: packet, ECN: uint8(mark), closing: c.state == StateClosing})
	if candidate != nil {
		candidate.sent += uint64(len(packet))
	}
	if c.cfg.StreamTrace != nil {
		c.tracePacket(&c.out[len(c.out)-1], frames)
	}
	c.stats.PacketsSent++
	if c.trace != nil {
		c.trace.Packet("transport:packet_sent", qlogType(level), pn, uint64(pathID), len(packet))
	}
	if c.perf != nil {
		c.notePacketLocked(frames, inFlight)
	}
	c.bytesSent += uint64(len(packet))
	if c.cfg.Role == Client && level == tlsquic.LevelHandshake {
		c.discardLevelLocked(tlsquic.LevelInitial)
	}
	for _, f := range frames {
		if _, isClose := f.(wire.ConnectionCloseFrame); isClose {
			now := time.Now()
			if c.lastCloseSent.IsZero() {
				c.closeDeadline = now.Add(multiplyDuration(c.closePTO, 3))
			}
			c.lastCloseSent = now
		}
	}
	if level == tlsquic.LevelEarly {
		for _, f := range frames {
			if sf, ok := outgoingStream(f); ok {
				c.earlyFrames = append(c.earlyFrames, sf)
			}
		}
		c.earlyAttempted = true
	}

	return nil
}

func (c *Connection) readKeyFor(h wire.Header) (tlsquic.EncryptionLevel, int, *packetprotection.Keys, bool) {
	if h.Form == wire.ShortHeader {
		return tlsquic.LevelApplication, 2, c.keysRead[tlsquic.LevelApplication], c.keysRead[tlsquic.LevelApplication] != nil
	}
	switch h.Type {
	case wire.PacketInitial:
		return tlsquic.LevelInitial, 0, c.keysRead[tlsquic.LevelInitial], c.keysRead[tlsquic.LevelInitial] != nil
	case wire.PacketHandshake:
		return tlsquic.LevelHandshake, 1, c.keysRead[tlsquic.LevelHandshake], c.keysRead[tlsquic.LevelHandshake] != nil
	case wire.PacketZeroRTT:
		return tlsquic.LevelEarly, 2, c.keysRead[tlsquic.LevelEarly], c.keysRead[tlsquic.LevelEarly] != nil
	}
	return 0, 0, nil, false
}
func (c *Connection) reassembleCrypto(level tlsquic.EncryptionLevel, off uint64, data []byte) ([]byte, error) {
	return c.crypto[level].receive(off, data)
}
func (c *Connection) DrainDatagrams() [][]byte {
	packets := c.DrainPathDatagrams()
	out := make([][]byte, len(packets))
	for i, p := range packets {
		out[i] = p.Data
	}
	return out
}

// SendDatagram sends one unreliable RFC 9221 message. The peer must have
// advertised max_datagram_frame_size; this method never silently fragments.
func (c *Connection) SendDatagram(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sendDatagramLocked(data)
}

// DatagramsEnabled reports whether both peers advertised RFC 9221.
func (c *Connection) DatagramsEnabled() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hasPeerTP && c.peerTP.MaxDatagramFrameSize > 0 && c.cfg.TransportParameters.MaxDatagramFrameSize > 0
}

// SendDatagram queues a datagram only if this stream is still writable.
// The caller supplies any application-level association (e.g. RFC 9297).
func (s *Stream) SendDatagram(data []byte) error {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if s.inner.SendClosed() {
		return streams.ErrStreamClosed
	}
	return s.conn.sendDatagramLocked(data)
}

func (c *Connection) sendDatagramLocked(data []byte) error {
	if c.state != StateEstablished || !c.hasPeerTP {
		return errors.New("transport: DATAGRAM requires an established connection")
	}
	if c.peerTP.MaxDatagramFrameSize == 0 || c.cfg.TransportParameters.MaxDatagramFrameSize == 0 {
		return errors.New("transport: DATAGRAM was not negotiated")
	}
	if len(c.pending) >= 256 {
		return streams.ErrWouldBlock
	}
	if len(data) > c.cfg.MaxDatagramSize {
		return errors.New("transport: DATAGRAM exceeds peer or path size limit")
	}
	size := 1 + wire.VarIntLen(uint64(len(data))) + len(data)
	if uint64(size) > c.peerTP.MaxDatagramFrameSize || size+128 > c.cfg.MaxDatagramSize {
		return errors.New("transport: DATAGRAM exceeds peer or path size limit")
	}
	frame := wire.DatagramFrame{Data: append([]byte(nil), data...), Length: true}
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: frame})
	return c.flushLocked()
}

// ReceiveDatagram waits for the next unreliable message or context
// cancellation. Messages may be dropped when the bounded receive queue fills.
func (c *Connection) ReceiveDatagram(ctx context.Context) ([]byte, error) {
	if ctx == nil {
		return nil, errors.New("transport: nil context")
	}
	select {
	case data := <-c.datagrams:
		return data, nil
	case <-c.closed:
		return nil, c.closedError()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (c *Connection) State() ConnState { c.mu.Lock(); defer c.mu.Unlock(); return c.state }

// TLSConnectionState returns the negotiated TLS state for diagnostics and
// application policy. The returned value is a snapshot.
func (c *Connection) TLSConnectionState() tls.ConnectionState {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tls.ConnectionState()
}

func (c *Connection) HandshakeConfirmed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.handshakeConfirmed
}
func (c *Connection) Err() error { c.mu.Lock(); defer c.mu.Unlock(); return c.closeErr }
func (c *Connection) Streams() *streams.Manager {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streamManager
}

// OpenStream allocates a local stream ID after peer transport parameters are
// available. The returned stream is owned by the connection's stream manager.
func (c *Connection) OpenStream(unidirectional bool) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.openStreamLocked(unidirectional)
}
func (c *Connection) openStreamLocked(unidirectional bool) (uint64, error) {
	if c.state != StateEstablished || !c.hasPeerTP {
		return 0, errors.New("transport: application streams require a completed TLS handshake and peer transport parameters")
	}
	if unidirectional {
		if c.openedLocalUni+c.reserved[1] >= c.peerMaxStreamsUni {
			if c.openedLocalUni < c.peerMaxStreamsUni {
				return 0, ErrPeerStreamLimit
			}
			if !c.hasUniStreamsBlocked || c.lastUniStreamsBlocked != c.peerMaxStreamsUni {
				c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.StreamsBlockedFrame{Limit: c.peerMaxStreamsUni}})
				c.lastUniStreamsBlocked = c.peerMaxStreamsUni
				c.hasUniStreamsBlocked = true
				_ = c.flushLocked()
			}
			return 0, ErrPeerStreamLimit
		}
		id := c.nextLocalUniID
		c.nextLocalUniID += 4
		c.openedLocalUni++
		c.hasUniStreamsBlocked = false
		if _, err := c.streamManager.Open(id, false, true); err != nil {
			return 0, err
		}
		c.streamManager.UpdateSendStreamLimit(id, c.peerTP.InitialMaxStreamDataUni)
		return id, nil
	}
	if c.earlyIndex < c.earlyCount {
		return 0, ErrPeerStreamLimit
	}
	if c.openedLocalBidi+c.reserved[0] >= c.peerMaxStreamsBidi {
		if c.openedLocalBidi < c.peerMaxStreamsBidi {
			return 0, ErrPeerStreamLimit
		}
		if !c.hasBidiStreamsBlocked || c.lastBidiStreamsBlocked != c.peerMaxStreamsBidi {
			c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.StreamsBlockedFrame{Bidirectional: true, Limit: c.peerMaxStreamsBidi}})
			c.lastBidiStreamsBlocked = c.peerMaxStreamsBidi
			c.hasBidiStreamsBlocked = true
			_ = c.flushLocked()
		}
		return 0, ErrPeerStreamLimit
	}
	id := c.nextLocalBidiID
	c.nextLocalBidiID += 4
	c.openedLocalBidi++
	c.hasBidiStreamsBlocked = false
	if _, err := c.streamManager.Open(id, true, true); err != nil {
		return 0, err
	}
	c.streamManager.UpdateSendStreamLimit(id, c.peerTP.InitialMaxStreamDataBidiRemote)
	c.streamManager.ExtendReceiveStreamLimit(id, c.cfg.TransportParameters.InitialMaxStreamDataBidiLocal)
	return id, nil
}

// getOrOpenPeerReceiveStreamLocked creates a peer-initiated stream when its
// first STREAM or RESET_STREAM frame implicitly opens it. Locally initiated
// streams must already have been opened by this endpoint.
func (c *Connection) getOrOpenPeerReceiveStreamLocked(id uint64) (*streams.Stream, error) {
	if st, ok := c.streamManager.Get(id); ok {
		read, _ := streamDirections(c.cfg.Role, id)
		if !read {
			return nil, errStreamState
		}
		return st, nil
	}
	if streamInitiatedByLocal(c.cfg.Role, id) {
		return nil, errStreamState
	}
	limit := c.localMaxStreamsBidi
	if id&2 != 0 {
		limit = c.localMaxStreamsUni
	}
	if id>>2 >= limit {
		return nil, errStreamLimit
	}
	canRead, canWrite := streamDirections(c.cfg.Role, id)
	if !canRead {
		return nil, errStreamState
	}
	return c.createPeerStreamLocked(id, canWrite)
}

func (c *Connection) validateClosedStreamFrameLocked(id, final, offset, length uint64, fin bool) error {
	if canRead, _ := streamDirections(c.cfg.Role, id); !canRead {
		return errStreamState
	}
	if offset > final || length > final-offset || fin && length != final-offset {
		return streams.ErrFinalSize
	}
	return nil
}

// maybeReapStreamLocked releases the stream from the manager once both
// directions are terminal. A completed stream still waiting in an accept queue
// is kept only as an object reference until the application accepts it.
func (c *Connection) maybeReapStreamLocked(id uint64, st *streams.Stream) {
	queued := c.incomingQueuedLocked(id)
	if queued && len(c.reapedIncoming) >= maxReapedIncoming {
		return
	}
	state, removed := streams.RetireComplete(c.streamManager, id, st)
	if !removed {
		return
	}
	if queued {
		if c.reapedIncoming == nil {
			c.reapedIncoming = make(map[uint64]*streams.Stream)
		}
		c.reapedIncoming[id] = st
	}
	c.rememberStreamLocked(id, state)
	delete(c.streamPriorities, id)
	delete(c.streamWindows, id)

	if streamInitiatedByLocal(c.cfg.Role, id) {
		return
	}
	dir := id >> 1 & 1
	limit, window := &c.localMaxStreamsBidi, c.cfg.TransportParameters.InitialMaxStreamsBidi
	if dir != 0 {
		limit, window = &c.localMaxStreamsUni, c.cfg.TransportParameters.InitialMaxStreamsUni
	}
	if *limit >= 1<<60 {
		return
	}
	c.reclaimed[dir]++
	if c.reclaimed[dir] < min(16, window/4) && *limit > c.incoming[dir].opened+window/2 {
		return
	}
	*limit = min(1<<60, *limit+c.reclaimed[dir])
	c.reclaimed[dir] = 0
	c.queueAppLocked(wire.MaxStreamsFrame{Bidirectional: dir == 0, Maximum: *limit})
}

func (c *Connection) localStreamReceiveLimit(id uint64) uint64 {
	if id&2 != 0 {
		return c.cfg.TransportParameters.InitialMaxStreamDataUni
	}
	if streamInitiatedByLocal(c.cfg.Role, id) {
		return c.cfg.TransportParameters.InitialMaxStreamDataBidiLocal
	}
	return c.cfg.TransportParameters.InitialMaxStreamDataBidiRemote
}

// SendStream reserves flow-control credit and submits up to one packet of
// 1-RTT stream data. If flow control accepts only a prefix, n reports that prefix and the
// caller may retry the remaining bytes. fin is applied only when all data was
// accepted.
func (c *Connection) SendStream(streamID uint64, data []byte, fin bool) (n int, err error) {
	waited := c.lockForStream()
	defer c.mu.Unlock()
	return c.sendStreamLocked(streamID, data, fin, waited)
}

const maxPending = 128

func (c *Connection) sendStreamLocked(streamID uint64, data []byte, fin bool, waited time.Duration) (n int, err error) {
	if c.state != StateEstablished {
		return 0, errors.New("transport: 1-RTT application data is not available")
	}
	if c.keysWrite[tlsquic.LevelApplication] == nil {
		return 0, errors.New("transport: 1-RTT write keys are unavailable")
	}
	st, ok := c.streamManager.Get(streamID)
	if !ok {
		return 0, errors.New("transport: stream is not open")
	}
	// Submitted requests own the send half through FIN, including periods
	// when a smaller 1-RTT window is blocking the remainder of a replay.
	if c.earlySubmission(streamID) {
		return 0, streams.ErrStreamClosed
	}
	requestedLen := len(data)
	// Admission estimates one packet. Revalidate on the actual send path.
	if size := c.streamPayload(streamID); len(data) > size {
		data = data[:size]
	}
	if c.writes.Enabled() {
		n, err := c.bufferLocked(st, data, streams.WriteOptions{Final: fin && len(data) == requestedLen}, waited)
		if err == nil && n < len(data) {
			// A nonblocking caller need not retry the unsent suffix.
			if c.notifyBlockedLocked(streamID) && c.perf != nil {
				c.perf.FlowBlocked++
			}
		}
		return n, err
	}
	if len(data) > 0 && len(c.pending) >= maxPending {
		if c.perf != nil {
			c.perf.QueueFull++
		}
		return 0, streams.ErrWouldBlock
	}
	off, n, err := st.WriteWithFIN(data, fin && len(data) == requestedLen)
	if n < len(data) && (err == nil || errors.Is(err, streams.ErrWouldBlock)) {
		if c.perf != nil {
			c.perf.FlowBlocked++
		}
		c.notifyBlockedLocked(streamID)
	}
	if err != nil && n == 0 {
		return 0, err
	}
	sendFin := fin && n == requestedLen
	if n == 0 && !sendFin {
		return 0, err
	}
	if trace := c.cfg.StreamTrace; trace != nil {
		defer func() {
			trace(StreamEvent{Kind: StreamQueued, Conn: c, StreamID: streamID, At: time.Now(), LockWait: waited})
		}()
	}
	// A newly queued FIN still needs delivery confirmation. Its ACK or a
	// later reset will perform the terminal stream check.
	if n == 0 && sendFin && mergePendingFIN(c.pending, streamID, off) {
		c.wakeLocked()
		return n, err
	}
	if n > 0 && len(c.pending) > 0 {
		tail := &c.pending[len(c.pending)-1]
		if prev, ok := outgoingStream(tail.frame); ok && tail.level == tlsquic.LevelApplication && prev.StreamID == streamID && !prev.Fin && prev.Offset+uint64(len(prev.Data)) == off && len(prev.Data)+n <= c.streamPayload(streamID) {
			prev.ExtendOwned(data[:n])
			prev.Fin = sendFin
			tail.frame = prev
			return n, err
		}
	}
	frame := wire.StreamFrame{StreamID: streamID, Offset: off, Fin: sendFin, Length: true}
	frame.OwnData(data[:n])
	c.queueAppLocked(frame)
	return n, err
}

func (c *Connection) PeerTransportParameters() (TransportParameters, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return cloneTransportParameters(c.peerTP), c.hasPeerTP
}

// idleTimeoutLocked returns the RFC 9000 negotiated idle timeout. A zero
// timeout from either endpoint means that endpoint did not request an idle
// timeout, so the non-zero peer value applies; if both are zero, it is disabled.
func (c *Connection) idleTimeoutLocked() time.Duration {
	local := millisecondsToDuration(c.cfg.TransportParameters.MaxIdleTimeout)
	peer := millisecondsToDuration(c.peerTP.MaxIdleTimeout)
	if local == 0 {
		return peer
	}
	if peer == 0 || local < peer {
		return local
	}
	return peer
}

func millisecondsToDuration(milliseconds uint64) time.Duration {
	const maxDurationMillis = uint64(1<<63-1) / uint64(time.Millisecond)
	if milliseconds > maxDurationMillis {
		return time.Duration(1<<63 - 1)
	}
	return time.Duration(milliseconds) * time.Millisecond
}

func (c *Connection) Close(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closeLocked(err)
}

func (c *Connection) closeLocked(err error) {
	if c.state == StateClosed {
		return
	}
	c.closeErr = err
	c.abortStreamsLocked()
	c.state = StateClosed
	if c.trace != nil {
		c.trace.State("closed")
	}
	c.closeOnce.Do(func() { close(c.closed) })
	c.signalActivityLocked()
	_ = c.tls.Close()
}

// CloseWithError sends an application CONNECTION_CLOSE when 1-RTT keys are
// available, then closes local state. It is idempotent.
func (c *Connection) CloseWithError(code uint64, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state >= StateClosing {
		return nil
	}
	c.initiateCloseLocked(wire.ConnectionCloseFrame{Application: true, ErrorCode: code, Reason: []byte(reason)}, &ConnectionCloseError{Application: true, Code: code, Reason: reason})
	return c.flushLocked()
}

// Stream is the blocking, connection-bound byte-stream API.
type Stream struct {
	conn  *Connection
	inner *streams.Stream
}

func (s *Stream) ID() uint64 { return s.inner.ID() }

// SetPriority sets this stream's RFC 9218 scheduling priority.
func (s *Stream) SetPriority(urgency uint8, incremental bool) error {
	if s == nil || s.conn == nil || s.inner == nil {
		return errors.New("transport: stream is nil")
	}
	return s.conn.SetStreamPriority(s.inner.ID(), urgency, incremental)
}

// Priority returns the stream's RFC 9218 priority, including the default.
func (s *Stream) Priority() StreamPriority {
	if s == nil || s.conn == nil || s.inner == nil {
		return defaultStreamPriority
	}
	return s.conn.StreamPriority(s.inner.ID())
}

// WasEarlyData reports whether this stream carried at least one accepted
// 0-RTT STREAM frame. Applications should use it to enforce their own
// replay-safe request handling even when the connection's ticket policy
// permits early data.
func (s *Stream) WasEarlyData() bool { return s.inner.WasEarlyData() }

func (s *Stream) Read(p []byte) (int, error) { return s.read(p, nil, false) }

// ReadData borrows a large DATA destination only when the reader blocks.
// Keep the general Read path separate so tiny frame headers stay on-stack.
func ReadData(s *Stream, p []byte) (int, error) {
	if len(p) < streams.MinReadOffer {
		return s.Read(p)
	}
	n, err := s.read(p, p, false)
	if err != nil {
		s.inner.WithdrawRead(p)
	}
	return n, err
}

func (s *Stream) read(p, offered []byte, varint bool) (int, error) {
	connWindow, streamWindow := s.conn.cfg.TransportParameters.InitialMaxData, s.conn.localStreamReceiveLimit(s.ID())
	if s.conn.cfg.AutoTuneReceiveWindow {
		// Conservative fast-path thresholds cover every allowed window size.
		connWindow = max(connWindow, s.conn.cfg.Streams.MaxBufferedBytes)
		streamWindow = max(streamWindow, s.conn.cfg.Streams.MaxStreamBufferedBytes)
		if s.conn.cfg.QuarterWindowUpdates {
			connWindow = min(connWindow, wire.MaxVarInt) * 2
			streamWindow = min(streamWindow, wire.MaxVarInt) * 2
		}
	}
	for {
		wait := streams.ReadWaitState{VarInt: varint}
		n, err, advance := streams.ReadOrWait(s.inner, p, offered, connWindow, streamWindow, &wait)
		if err != streams.ErrWouldBlock {
			if !advance {
				return n, err
			}
			s.conn.mu.Lock()
			// A final read may need retirement alone. Consume already
			// measured both windows while advancing the receive offsets.
			if n > 0 && wait.Credit && s.conn.updateCreditLocked(s.inner, true) && s.conn.keysWrite[tlsquic.LevelApplication] != nil {
				if s.conn.scheduler != nil {
					s.conn.wakeLocked()
				} else {
					_ = s.conn.flushLocked()
				}
			}
			s.conn.maybeReapStreamLocked(s.inner.ID(), s.inner)
			s.conn.mu.Unlock()
			return n, err
		}
		var start time.Time
		if s.conn.perf != nil {
			start = time.Now()
		}
		var closed bool
		select {
		case _, open := <-wait.Ready:
			closed = !open && s.inner.ReadEnded() && s.conn.State() >= StateClosing
		case <-deadlineTimer(wait.Deadline):
		case <-s.conn.closed:
			closed = true
		}
		if s.conn.perf != nil {
			s.conn.recordWait(start, false)
		}
		if closed {
			return 0, s.conn.closedError()
		}
	}
}

// Advance receive limits only when bytes have actually been read or
// explicitly discarded. A high offset alone must never inflate the window.
func (c *Connection) extendReceiveCreditLocked(st *streams.Stream) bool {
	return c.updateCreditLocked(st, false)
}
func (c *Connection) updateCreditLocked(st *streams.Stream, reading bool) bool {
	if c.state >= StateClosing {
		return false
	}
	before := len(c.pending)
	limit, _, _ := c.streamManager.ReceiveUsage()
	if next := c.receiveLimitLocked(0, true, limit, c.streamManager.Consumed(), c.cfg.TransportParameters.InitialMaxData, reading); next > limit {
		c.streamManager.ExtendReceiveLimits(next, 0)
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxDataFrame{Maximum: next}})
	}
	if !st.ReadEnded() {
		if _, final := st.ReceiveFinalSize(); !final {
			id := st.ID()
			limit = c.streamManager.ReceiveStreamLimit(id)
			if next := c.receiveLimitLocked(id, false, limit, st.ReceiveOffset(), c.localStreamReceiveLimit(id), reading); next > limit {
				c.streamManager.ExtendReceiveStreamLimit(id, next)
				c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxStreamDataFrame{StreamID: id, Maximum: next}})
			}
		}
	}
	return before != len(c.pending)
}

// ReadEnded checks for a terminal read without allocating a ReadDone channel.
func ReadEnded(s *Stream) bool { return s.inner.ReadEnded() }

// ReadEOF reports whether all bytes through a normal FIN were consumed.
func ReadEOF(s *Stream) bool { return s.inner.ReadEOF() }

// ReadAbortSignal only creates a subscription if the caller will wait.
func ReadAbortSignal(s *Stream, subscribe bool) <-chan struct{} {
	return streams.ReadAbortSignal(s.inner, subscribe)
}

// ReadDone signals EOF, cancellation, reset, or connection shutdown.
func (s *Stream) ReadDone() <-chan struct{} { return s.inner.ReadDone() }

// AfterAbort schedules f on a reset, STOP_SENDING or connection shutdown.
// The returned function unregisters a pending callback.
func (s *Stream) AfterAbort(f func()) func() { return s.inner.AfterAbort(f) }

// ReadAborted signals reset, cancellation or shutdown, but not a normal FIN.
func (s *Stream) ReadAborted() <-chan struct{} { return s.inner.ReadAborted() }

// Write implements io.Writer. SendStream remains the single-packet API.
func (s *Stream) Write(p []byte) (int, error) { return s.write(p, streams.WriteOptions{}) }

// WriteFinal writes p and submits FIN with its last byte. A short write
// returns an error and leaves FIN unsubmitted. An empty p acts like Close.
func (s *Stream) WriteFinal(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, s.Close()
	}
	return s.write(p, streams.WriteOptions{Final: true})
}

func (s *Stream) writeDirectLocked(p []byte, final bool, waited time.Duration) (n int, err error) {
	// Bound lock ownership while amortizing admission over consecutive
	// packet-sized pieces of a large Write.
	for i := 0; i < 16 && n < len(p); i++ {
		part := p[n:]
		// Use spare space in the last queued STREAM for the start of
		// a following Write. sendStreamLocked rechecks offset, FIN,
		// encryption level and flow credit before combining any bytes.
		if i == 0 && len(part) > 1024 && len(s.conn.pending) > 0 {
			last := s.conn.pending[len(s.conn.pending)-1]
			if prev, ok := outgoingStream(last.frame); ok && prev.StreamID == s.ID() && !prev.Fin && last.level == tlsquic.LevelApplication {
				if room := s.conn.streamPayload(s.ID()) - len(prev.Data); room > 0 && room < len(part) {
					part = part[:room]
				}
			}
		}
		k, e := s.conn.sendStreamLocked(s.ID(), part, final && n+len(part) == len(p), waited)
		waited = 0
		n += k
		if e != nil || k == 0 {
			err = e
			break
		}
	}
	return n, err
}

// WriteStatic accepts only a permanent read-only snapshot. Use a free
// function because Stream is also a public alias. Unmanaged endpoints
// retain their ordinary copying path.
func WriteStatic(s *Stream, p []byte) (int, error) {
	return s.write(p, streams.WriteOptions{Immutable: true})
}

// WriteChunk submits initialized bytes of a transport-owned chunk.
// The producer keeps its reference until this method returns.
func WriteChunk(s *Stream, c *wire.SendChunk, start, end int) (int, error) {
	return s.write(c.Bytes()[start:end:end], streams.WriteOptions{Chunk: c})
}

func (s *Stream) write(p []byte, opts streams.WriteOptions) (int, error) {
	if len(p) > 0 && s.conn.earlySubmission(s.ID()) {
		return 0, streams.ErrStreamClosed
	}
	total := 0
	var waited time.Duration
	for len(p) > 0 {
		if s.conn.writes.Enabled() {
			n, err := s.publish(p, opts, waited)
			if err != streams.ErrWouldBlock && err != streams.ErrSendQueueFull {
				total += n
				if err != nil {
					return total, err
				}
				p = p[n:]
				waited = 0
				continue
			}
		}
		waited += s.conn.lockForStream()
		var n int
		var err error
		if s.conn.writes.Enabled() {
			n, err = s.conn.bufferLocked(s.inner, p, opts, waited)
		} else {
			n, err = s.writeDirectLocked(p, opts.Final, waited)
		}
		var wait chan struct{}
		if n == 0 && errors.Is(err, streams.ErrWouldBlock) {
			if s.conn.activity == nil {
				s.conn.activity = make(chan struct{})
			}
			wait = s.conn.activity
		}
		s.conn.mu.Unlock()
		total += n
		p = p[n:]
		if err != nil && !errors.Is(err, streams.ErrWouldBlock) {
			return total, err
		}
		if n != 0 {
			waited = 0
			continue
		}
		changed, at, deadlineErr := s.inner.WriteWait()
		if deadlineErr != nil {
			return total, deadlineErr
		}
		var start time.Time
		if s.conn.perf != nil {
			start = time.Now()
		}
		var aborted, closed bool
		select {
		case <-wait:
		case <-changed:
		case <-deadlineTimer(at):
		case <-s.WriteAborted():
			aborted = true
		case <-s.conn.closed:
			closed = true
		}
		if s.conn.perf != nil {
			s.conn.recordWait(start, true)
		}
		if closed {
			return total, s.conn.closedError()
		}
		if aborted {
			if _, stopped := s.StopCode(); stopped {
				return total, streams.ErrStopped
			}
			if s.conn.State() >= StateClosing {
				return total, s.conn.closedError()
			}
			return total, streams.ErrStreamClosed
		}
	}
	return total, nil
}

// Close ends the stream's sending direction with FIN.
func (s *Stream) Close() error {
	if s.conn.writes.Enabled() && !s.conn.earlySubmission(s.ID()) {
		_, err := s.inner.BufferWrite(&s.conn.writes, nil, true, 0)
		return err
	}
	_, err := s.conn.SendStream(s.inner.ID(), nil, true)
	return err
}

// CancelRead sends STOP_SENDING for this stream.
func (s *Stream) CancelRead(code uint64) error {
	s.conn.mu.Lock()
	defer s.conn.mu.Unlock()
	if !s.conn.hasPeerTP || s.conn.keysWrite[tlsquic.LevelApplication] == nil {
		return errors.New("transport: STOP_SENDING requires 1-RTT")
	}
	if canRead, _ := streamDirections(s.conn.cfg.Role, s.ID()); !canRead {
		return errStreamState
	}
	if _, ok := s.conn.streamManager.Get(s.inner.ID()); !ok {
		return nil
	}
	if code > wire.MaxVarInt {
		return wire.ErrValueRange
	}
	if s.inner.CancelRead() {
		s.conn.pending = append(s.conn.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.StopSendingFrame{StreamID: s.inner.ID(), ErrorCode: code}})
	}
	s.conn.extendReceiveCreditLocked(s.inner)
	s.conn.maybeReapStreamLocked(s.ID(), s.inner)
	return s.conn.flushLocked()
}

func (c *Connection) signalActivityLocked() {
	if c.activity != nil {
		close(c.activity)
		c.activity = nil
	}
	if c.state >= StateClosing {
		c.wakeOpenersLocked(0)
		c.wakeOpenersLocked(1)
		c.signalHandshakeLocked()
		c.wakeLocked()
	}
}

func (c *Connection) closedError() error {
	if err := c.Err(); err != nil {
		return err
	}
	return errors.New("transport: connection closed")
}
func (c *Connection) failLocked(err error) error {
	c.initiateTransportCloseLocked(0x01, 0, err.Error()) // INTERNAL_ERROR
	return err
}
func lostPacketType(space int, p recovery.SentPacket) string {
	if p.Early {
		return "0RTT"
	}
	return qlogType(spaceLevel(space))
}

func qlogType(level tlsquic.EncryptionLevel) string {
	return [...]string{"initial", "0RTT", "handshake", "1RTT"}[level]
}

func qlogPath(r *mpRoute) uint64 {
	if r == nil {
		return 0
	}
	return uint64(r.id)
}

func spaceLevel(s int) tlsquic.EncryptionLevel {
	switch s {
	case 0:
		return tlsquic.LevelInitial
	case 1:
		return tlsquic.LevelHandshake
	default:
		return tlsquic.LevelApplication
	}
}
func levelSpace(l tlsquic.EncryptionLevel) int {
	switch l {
	case tlsquic.LevelInitial:
		return 0
	case tlsquic.LevelHandshake:
		return 1
	default:
		return 2
	}
}
func equalCID(a, b []byte) bool {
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
func streamDirections(role Role, id uint64) (read, write bool) {
	local := id&1 == 0
	if role == Server {
		local = !local
	}
	if id&2 == 0 {
		return true, true
	}
	return !local, local
}
func streamInitiatedByLocal(role Role, id uint64) bool {
	clientInitiated := id&1 == 0
	return (role == Client && clientInitiated) || (role == Server && !clientInitiated)
}
func packetNumberLen(next uint64, largestAcked int64) int {
	delta := next + 1
	if largestAcked >= 0 {
		delta = next - uint64(largestAcked)
	}
	if delta >= 1<<61 {
		return 4
	}
	need := delta * 2
	for n := 1; n < 4; n++ {
		if need < uint64(1)<<uint(8*n) {
			return n
		}
	}
	return 4
}

func makeController(cfg ConnConfig) (*recovery.Controller, error) {
	cc := recovery.New(cfg.MaxDatagramSize, 25*time.Millisecond)
	switch cfg.CongestionControl {
	case "", "newreno":
	case "auto":
		if err := cc.EnableAuto(); err != nil {
			return nil, err
		}
	case "reno":
		if err := cc.EnableReno(); err != nil {
			return nil, err
		}
	case "cubic":
		if err := cc.EnableCubic(); err != nil {
			return nil, err
		}
	case "bbr2", "bbrv2":
		if err := cc.EnableBBRv2(congestion.Config{MaxDatagramSize: cfg.MaxDatagramSize}); err != nil {
			return nil, err
		}
	case "bbr":
		if err := cc.EnableBBR(congestion.Config{MaxDatagramSize: cfg.MaxDatagramSize}); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("transport: unsupported congestion controller %q", cfg.CongestionControl)
	}
	return cc, nil
}

func (c *Connection) handleAckLocked(level tlsquic.EncryptionLevel, space int, x wire.AckFrame, r *mpRoute) error {
	ps, largest, cc := &c.spaces[space], &c.largestAcked[space], c.recovery
	if r != nil {
		ps, largest, cc = &r.pn, &r.largestAcked, r.cc
	}

	if level == tlsquic.LevelApplication && r == nil && c.primaryAbandonedLocked() {
		return nil
	}
	if level == tlsquic.LevelEarly {
		return errors.New("transport: ACK is forbidden in 0-RTT")
	}
	if len(x.Ranges) == 0 || x.LargestAcked >= ps.next {
		return errors.New("transport: ACK acknowledges an unsent packet number")
	}
	if (*largest) < 0 || int64(x.LargestAcked) > (*largest) {
		(*largest) = int64(x.LargestAcked)
	}
	if level == tlsquic.LevelApplication {
		if r == nil {
			c.keyUpdate.noteAck(x.Ranges, time.Now())
		} else {
			c.keyUpdate.notePathAck(r.id, x.Ranges, time.Now())
		}
	}
	exponent := c.peerTP.AckDelayExponent
	if exponent > 20 {
		exponent = 20
	}
	unit := time.Microsecond << exponent
	ackDelay := time.Duration(1<<63 - 1)
	if unit > 0 && x.Delay <= uint64((1<<63-1)/int64(unit)) {
		ackDelay = time.Duration(x.Delay) * unit
	}
	var ecn *recovery.ECNCounts
	if x.ECN != nil {
		ecn = &recovery.ECNCounts{ECT0: x.ECN.ECT0, ECT1: x.ECN.ECT1, CE: x.ECN.CE}
	}
	now, before := time.Now(), cc.BytesInFlight()
	acked, lost, recErr := cc.TakeAcknowledged(&c.ackScratch, recovery.Space(space), x.Ranges, ackDelay, ecn, now)
	if recErr != nil {
		return recErr
	}
	if c.mp == nil && space == int(recovery.Application) {
		if c.bulk != nil || before >= bulkFloor/2 {
			c.observeBulk(now, before, len(lost) != 0)
		}
		if feedback := c.spaces[space].feedback; feedback != nil {
			feedback.confirm(x.Ranges)
		}
	}
	if c.cfg.Role == Client && level == tlsquic.LevelHandshake {
		c.recovery.SetPeerAddressValidated()
	}
	c.applyAcknowledgedLocked(acked)
	if space == 2 && r == nil && c.cfg.DiscoverMTU {
		for _, p := range acked {
			c.mtuResult(p, true)
		}
		for _, p := range lost {
			c.mtuResult(p, false)
		}
		c.checkBlackHole()
	}
	// These packets may alias the retired prefix of the send history.
	// Finish with it before processing losses or sending anything else.
	clear(acked)
	for _, lp := range lost {
		if lp.MTUProbe {
			continue
		}
		c.stats.LostPackets++
		if c.trace != nil {
			c.trace.Packet("recovery:packet_lost", lostPacketType(space, lp), lp.Number, qlogPath(r), lp.Bytes)
		}
		c.requeueLocked(space, lp.Frames.Values())
	}
	return nil
}

// TryWrite submits at most one fragment without waiting for the scheduler
// or flow credit. A short count leaves the remaining suffix with the caller.
// Intended for ordered protocol instructions with an asynchronous fallback.
func (s *Stream) TryWrite(p []byte) (int, error) {
	if !s.conn.mu.TryLock() {
		return 0, nil
	}
	defer s.conn.mu.Unlock()
	n, err := s.conn.sendStreamLocked(s.ID(), p, false, 0)
	if errors.Is(err, streams.ErrWouldBlock) {
		err = nil
	}
	return n, err
}
