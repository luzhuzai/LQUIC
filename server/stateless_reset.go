package server

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"hash"
	"net"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// resetToken is a PRF of the opaque, server-selected CID. This permits
// resetting a lost connection without retaining any per-connection state.
func (s *Server) resetToken(cid []byte) [16]byte {
	mac := hmac.New(sha256.New, s.resetKey[:])
	mac.Write(cid)
	return [16]byte(mac.Sum(nil))
}

// Hash peer tokens with a separate, process-local secret before indexing them.
// This avoids comparing raw tokens with a timing-dependent map lookup.
func (s *Server) resetIndex(token []byte) [16]byte {
	mac, _ := s.indexMACs.Get().(hash.Hash)
	if mac == nil {
		mac = hmac.New(sha256.New, s.indexKey[:])
	}
	mac.Reset()
	mac.Write(token)
	var sum [32]byte
	mac.Sum(sum[:0])
	s.indexMACs.Put(mac)
	return [16]byte(sum[:16])
}

func (s *Server) indexPeerToken(token []byte, primary string, active bool) {
	key := s.resetIndex(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	if active {
		if s.resetRoutes[key] == nil {
			s.resetRoutes[key] = make(map[string]struct{})
		}
		s.resetRoutes[key][primary] = struct{}{}
	} else {
		delete(s.resetRoutes[key], primary)
		if len(s.resetRoutes[key]) == 0 {
			delete(s.resetRoutes, key)
		}
	}
}

// A stateless reset uses a random prefix, so CID routing alone cannot find
// the connection. Only a token in use on this source address can match.
func (s *Server) detectResetOn(udp *net.UDPConn, data []byte, addr *net.UDPAddr) bool {
	if udp == nil || addr == nil || len(data) < 21 {
		return false
	}
	key := s.resetIndex(data[len(data)-16:])
	s.mu.Lock()
	var matches []peerConn
	for primary := range s.resetRoutes[key] {
		if entry, ok := s.active[primary]; ok && entry.conn != nil {
			matches = append(matches, entry)
		}
	}
	s.mu.Unlock()
	path := transport.Path{Local: localEndpoint(udp), Remote: addrPort(addr)}
	for _, entry := range matches {
		if entry.conn.HandleStatelessResetFrom(data, path) {
			return true
		}
	}
	return false
}

// Unknown short-header packets may target an endpoint that lost its state.
// Send only a shorter packet, so two stateless endpoints cannot loop.
func (s *Server) statelessReset(data []byte, h wire.Header) []byte {
	if h.Form != wire.ShortHeader || h.FirstByte&0x40 == 0 || len(h.DestConnID) == 0 ||
		len(data) < 21+len(h.DestConnID) {
		return nil
	}
	packet := make([]byte, min(len(data)-1, 42))
	prefix := packet[:len(packet)-16]
	if _, err := rand.Read(prefix); err != nil {
		return nil
	}
	prefix[0] = (prefix[0] & 0x3f) | 0x40
	token := s.resetToken(h.DestConnID)
	copy(packet[len(prefix):], token[:])
	return packet
}
