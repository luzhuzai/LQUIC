package transport

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

var ErrVersionNegotiation = errors.New("transport: VERSION_NEGOTIATION_ERROR")

// VersionInformation carries the authenticated Chosen Version and Available
// Versions from RFC 9368 section 3, in descending preference order on clients.
type VersionInformation struct {
	Chosen    wire.Version
	Available []wire.Version
}

func (v VersionInformation) validate(sender ParameterSender) error {
	if v.Chosen == 0 || slices.Contains(v.Available, 0) || (sender == ClientParameters && !slices.Contains(v.Available, v.Chosen)) {
		return fmt.Errorf("%w: invalid version_information", ErrTransportParameter)
	}
	return nil
}

func parseVersionInformation(b []byte) (*VersionInformation, error) {
	if len(b) < 4 || len(b)%4 != 0 {
		return nil, fmt.Errorf("%w: invalid version_information length", ErrTransportParameter)
	}
	v := &VersionInformation{Chosen: wire.Version(binary.BigEndian.Uint32(b))}
	for b = b[4:]; len(b) > 0; b = b[4:] {
		v.Available = append(v.Available, wire.Version(binary.BigEndian.Uint32(b)))
	}
	return v, nil
}

func (v VersionInformation) encode() []byte {
	b := binary.BigEndian.AppendUint32(nil, uint32(v.Chosen))
	for _, ver := range v.Available {
		b = binary.BigEndian.AppendUint32(b, uint32(ver))
	}
	return b
}

func (c *Connection) Version() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return uint32(c.cfg.Version)
}

// ReceivedInitial gates Retry and VN processing on authentication, not just
// the arrival of some bytes on the socket.
func (c *Connection) ReceivedInitial() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.peerInitialSourceCID != nil
}

func (c *Connection) processVersionLocked(peer *VersionInformation) error {
	if peer == nil {
		if c.cfg.Version == wire.Version1 && c.originalVersion == wire.Version1 {
			// RFC 9368 section 8's special case for pre-extension v1 peers.
			peer = &VersionInformation{Chosen: wire.Version1, Available: []wire.Version{wire.Version1}}
		} else if c.cfg.Version == wire.Version2 && c.originalVersion == wire.Version2 &&
			!c.cfg.AfterVersionNegotiation &&
			(c.cfg.Role == Server || len(c.cfg.Versions) == 1 && c.cfg.Versions[0] == wire.Version2) {
			// RFC 9368 section 4 permits a server to complete the handshake
			// without the client's parameter. Keep the original version
			// because the peer offered no alternatives. Clients still
			// require pinned v2 here. We always send our own parameter
			// (RFC 9369 section 4) and validate every received one.
			return nil
		} else {
			return fmt.Errorf("%w: missing version_information", ErrVersionNegotiation)
		}
	}
	if peer.Chosen != c.cfg.Version {
		return fmt.Errorf("%w: chosen version differs from packet version", ErrVersionNegotiation)
	}
	if c.cfg.Role == Server {
		if c.cfg.PreferVersions {
			for _, v := range c.cfg.Versions {
				if slices.Contains(peer.Available, v) {
					if v != c.cfg.Version {
						return c.switchVersionLocked(v)
					}
					break
				}
			}
		}
		return nil
	}
	if !slices.Contains(c.cfg.Versions, peer.Chosen) {
		return ErrVersionNegotiation
	}
	if c.cfg.AfterVersionNegotiation {
		if len(peer.Available) == 0 {
			return ErrVersionNegotiation
		}
		for _, v := range c.cfg.Versions {
			if v == peer.Chosen || slices.Contains(peer.Available, v) {
				if v != c.originalVersion {
					return fmt.Errorf("%w: unverified version fallback", ErrVersionNegotiation)
				}
				break
			}
		}
	}
	return nil
}

func (c *Connection) switchVersionLocked(v wire.Version) error {
	client, server, err := packetprotection.InitialSecretsForVersion(c.cfg.InitialDestinationCID, packetprotection.Version(v))
	if err != nil {
		return err
	}
	if c.cfg.Role == Server {
		c.originalInitialRead = c.keysRead[0]
		c.keysRead[0], c.keysWrite[0] = client, server
		c.cfg.TransportParameters.VersionInformation.Chosen = v
	} else {
		c.keysRead[0], c.keysWrite[0] = server, client
	}
	c.sealed[tlsquic.LevelInitial] = 0
	c.cfg.Version = v
	if c.sessionCache != nil {
		c.sessionCache.version = v
	}
	c.tls.SetVersion(packetprotection.Version(v))
	c.versionDecided = true
	return nil
}

func (c *Connection) acceptsVersionLocked(h wire.Header) bool {
	if h.Form == wire.ShortHeader {
		return true
	}
	if h.Type == wire.PacketZeroRTT {
		return c.cfg.Role == Server && h.Version == c.originalVersion
	}
	if h.Version == c.cfg.Version {
		return true
	}
	if h.Type != wire.PacketInitial || c.keysRead[0] == nil {
		return false
	}
	if c.cfg.Role == Server {
		return c.originalInitialRead != nil && h.Version == c.originalVersion
	}
	return !c.versionDecided && slices.Contains(c.cfg.Versions, h.Version)
}

// ApplyRetry authenticates a Retry and resends the existing TLS flight using
// new Initial protection. No TLS restart and no packet number reuse (RFC 9000
// section 17.2.5.3). Invalid and repeated Retries are ignored.
func (c *Connection) ApplyRetry(data []byte) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Role != Client || c.cfg.HasRetrySourceCID || c.peerInitialSourceCID != nil || c.state != StateHandshaking {
		return false, nil
	}
	h, _, err := wire.ParseHeader(data, 0)
	if err != nil || h.Type != wire.PacketRetry || h.Version != c.cfg.Version || !equalCID(h.DestConnID, c.cfg.LocalConnID) ||
		equalCID(h.SrcConnID, c.cfg.InitialDestinationCID) || wire.ValidateRetryIntegrity(data, c.cfg.InitialDestinationCID) != nil {
		return false, nil
	}
	chunkSize := c.cfg.MaxDatagramSize - 100 - len(h.Token)
	if chunkSize < 1 {
		return false, nil
	}
	client, server, err := packetprotection.InitialSecretsForVersion(h.SrcConnID, packetprotection.Version(h.Version))
	if err != nil {
		return false, err
	}
	c.cfg.OriginalDestinationCID, c.cfg.HasOriginalDestinationCID = c.cfg.InitialDestinationCID, true
	c.cfg.RetrySourceCID, c.cfg.HasRetrySourceCID = h.SrcConnID, true
	c.cfg.PeerConnID, c.cfg.InitialDestinationCID, c.cfg.InitialToken = h.SrcConnID, h.SrcConnID, h.Token
	c.keysRead[0], c.keysWrite[0] = server, client
	c.sealed[tlsquic.LevelInitial] = 0
	c.recovery.ResetPath(time.Now())
	var early []queuedFrame
	for _, q := range c.pending {
		if q.level == tlsquic.LevelEarly {
			early = append(early, q)
		}
	}
	c.pending, c.out = nil, nil
	for off := 0; off < len(c.clientHello); {
		end := min(off+chunkSize, len(c.clientHello))
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelInitial, frame: wire.CryptoFrame{Offset: uint64(off), Data: c.clientHello[off:end]}})
		off = end
	}
	for _, f := range c.earlyFrames {
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelEarly, frame: f})
	}
	c.earlyFrames = nil
	c.pending = append(c.pending, early...)
	return true, c.flushLocked()
}

// The client cache key is derived by crypto/tls from the server name alone.
// Scope cache reads and writes to their respective wire versions, including
// the case where compatible negotiation changed the version during the flight.
type versionCache struct {
	tls.ClientSessionCache
	version wire.Version
}

func (c *versionCache) key(k string) string { return fmt.Sprintf("lquic-%08x:%s", c.version, k) }
func (c *versionCache) Get(k string) (*tls.ClientSessionState, bool) {
	return c.ClientSessionCache.Get(c.key(k))
}
func (c *versionCache) Put(k string, s *tls.ClientSessionState) {
	c.ClientSessionCache.Put(c.key(k), s)
}
func scopeSessionTickets(cfg *ConnConfig) *versionCache {
	cfg.TLSConfig = cfg.TLSConfig.Clone()
	tc := cfg.TLSConfig
	if cfg.Role == Client {
		if tc.ClientSessionCache == nil {
			return nil
		}
		cache := &versionCache{tc.ClientSessionCache, cfg.Version}
		tc.ClientSessionCache = cache
		return cache
	}
	unwrap := tc.UnwrapSession
	if unwrap == nil {
		unwrap = tc.DecryptTicket
	}
	ver := cfg.Version
	tc.UnwrapSession = func(identity []byte, cs tls.ConnectionState) (*tls.SessionState, error) {
		ss, err := unwrap(identity, cs)
		if err != nil || ss == nil {
			return ss, err
		}
		p, ok := cachedServerTransportParameters(ss.Extra)
		if !ok || p.VersionInformation == nil || p.VersionInformation.Chosen != ver {
			return nil, nil
		}
		return ss, nil
	}
	return nil
}
