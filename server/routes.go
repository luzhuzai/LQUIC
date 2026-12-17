package server

import (
	"net"
	"slices"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// peerConn is copied on migration and during shutdown. All copies share
// one peerState, which also distinguishes successive uses of the same key.
// The server mutex protects both reverse indexes, not sendMu.
type peerState struct {
	server  *Server
	worker  *packetWorker
	primary string
	sendMu  sync.Mutex

	aliases   []string
	resetKeys [][16]byte
}

// Callers reserve unique CIDs while holding the routing lock.
func (p *peerState) addAliasLocked(alias string) {
	if p.aliases == nil {
		// The Initial DCID plus the transport's pool of up to four local CIDs.
		p.aliases = make([]string, 0, 5)
	}
	p.server.routes[alias] = p.primary
	p.aliases = append(p.aliases, alias)
}

// Reserve the alias before the transport advertises it to the peer.
func (p *peerState) generateConnectionID() ([]byte, error) {
	s := p.server
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active[p.primary].peerState != p {
		return nil, net.ErrClosed
	}
	cid, err := s.newCIDLocked(wire.Header{})
	if err == nil {
		p.addAliasLocked(string(cid))
	}
	return cid, err
}

func (p *peerState) onLocalCID(cid []byte, active bool) {
	if active {
		return // already reserved by generateConnectionID
	}
	s := p.server
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active[p.primary].peerState != p {
		return
	}
	if i := slices.Index(p.aliases, string(cid)); i >= 0 {
		if s.routes[p.aliases[i]] == p.primary {
			delete(s.routes, p.aliases[i])
		}
		p.aliases = slices.Delete(p.aliases, i, i+1)
	}
}

// Most reset tokens belong to one peer. Only allocate a set when a peer
// supplies the same token as another connection.
type resetOwners struct {
	single *peerState
	shared map[*peerState]struct{}
}

func (p *peerState) indexPeerToken(token []byte, active bool) {
	s := p.server
	key := s.resetIndex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.active[p.primary].peerState != p {
		return
	}
	i := slices.Index(p.resetKeys, key)
	if !active {
		if i >= 0 {
			p.removeResetLocked(key)
			p.resetKeys = slices.Delete(p.resetKeys, i, i+1)
		}
		return
	}
	if i >= 0 {
		return
	}
	owners := s.resetRoutes[key]
	switch {
	case owners.single != nil:
		s.resetRoutes[key] = resetOwners{shared: map[*peerState]struct{}{owners.single: {}, p: {}}}
	case owners.shared != nil:
		owners.shared[p] = struct{}{}
	default:
		s.resetRoutes[key] = resetOwners{single: p}
	}
	p.resetKeys = append(p.resetKeys, key)
}

func (p *peerState) removeResetLocked(key [16]byte) {
	owners := p.server.resetRoutes[key]
	if owners.single == p {
		delete(p.server.resetRoutes, key)
	} else if owners.shared != nil {
		delete(owners.shared, p)
		if len(owners.shared) == 1 {
			for remaining := range owners.shared {
				p.server.resetRoutes[key] = resetOwners{single: remaining}
			}
		}
	}
}

// A connection can close twice, or after its last CID was reassigned.
// Visit only its own routes and never detach a replacement connection.
func (s *Server) removeConnection(p *peerState) {
	s.mu.Lock()
	e := s.active[p.primary]
	if e.peerState != p {
		s.mu.Unlock()
		return
	}
	delete(s.active, p.primary)
	for _, alias := range p.aliases {
		if s.routes[alias] == p.primary {
			delete(s.routes, alias)
		}
	}
	for _, key := range p.resetKeys {
		p.removeResetLocked(key)
	}
	p.aliases = nil
	p.resetKeys = nil
	s.mu.Unlock()
	if e.conn != nil && e.worker != nil {
		e.worker.scheduler.Detach(e.conn)
	}
}
