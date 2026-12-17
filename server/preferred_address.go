package server

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Bind concrete unicast addresses. A wildcard has no unambiguous value for
// the peer's transport parameter. Port zero picks an ephemeral bound port.
func listenPreferred(network, address string) (*net.UDPConn, error) {
	if address == "" {
		return nil, nil
	}
	a, err := net.ResolveUDPAddr(network, address)
	if err != nil {
		return nil, err
	}
	if a.Zone != "" || a.IP == nil || a.IP.IsUnspecified() || a.IP.IsMulticast() ||
		a.IP.Equal(net.IPv4bcast) || (network == "udp4") != (a.IP.To4() != nil) {
		return nil, fmt.Errorf("lquic server: invalid %s preferred address %q", network, address)
	}
	return net.ListenUDP(network, a)
}

// PreferredAddresses returns newly allocated copies of the two addresses
// advertised to the client. Unconfigured families are nil.
func (s *Server) PreferredAddresses() (ipv4, ipv6 *net.UDPAddr) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.preferred4 != nil {
		ipv4 = cloneUDPAddr(s.preferred4.LocalAddr().(*net.UDPAddr))
	}
	if s.preferred6 != nil {
		ipv6 = cloneUDPAddr(s.preferred6.LocalAddr().(*net.UDPAddr))
	}
	return
}

// preferredParameterLocked encodes the addresses and reserves sequence 1.
// Both advertised families share the same connection-specific CID and token.
func (s *Server) preferredParameterLocked(h wire.Header, serverCID []byte) (value, cid []byte, err error) {
	if s.preferred4 == nil && s.preferred6 == nil {
		return nil, nil, nil
	}
	value = make([]byte, 25)
	if s.preferred4 != nil {
		a := s.preferred4.LocalAddr().(*net.UDPAddr)
		copy(value[:4], a.IP.To4())
		binary.BigEndian.PutUint16(value[4:6], uint16(a.Port))
	}
	if s.preferred6 != nil {
		a := s.preferred6.LocalAddr().(*net.UDPAddr)
		copy(value[6:22], a.IP.To16())
		binary.BigEndian.PutUint16(value[22:24], uint16(a.Port))
	}
	cid, err = s.newCIDLocked(h)
	if err != nil {
		return nil, nil, err
	}
	if equalCID(cid, serverCID) {
		return nil, nil, errors.New("lquic server: preferred address CID duplicates initial CID")
	}
	token := s.resetToken(cid)
	value[24] = byte(len(cid))
	value = append(value, cid...)
	return append(value, token[:]...), cid, nil
}

func addrPort(a *net.UDPAddr) netip.AddrPort {
	ap := a.AddrPort()
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func localEndpoint(conn *net.UDPConn) netip.AddrPort {
	return addrPort(conn.LocalAddr().(*net.UDPAddr))
}
