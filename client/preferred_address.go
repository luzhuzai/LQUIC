package client

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

// ErrNoPreferredAddress means the server did not advertise a usable address.
var ErrNoPreferredAddress = errors.New("lquic client: server has no usable preferred address")

// PreferredAddress chooses an advertised unicast address, preferring the
// address family of the original connection. Only fresh, authenticated
// transport parameters are eligible, never values from a session ticket.
func (c *Client) PreferredAddress() (*net.UDPAddr, error) {
	c.mu.Lock()
	conn, udp := c.conn, c.udp
	closed := c.closed
	c.mu.Unlock()
	if closed || conn == nil || udp == nil || conn.State() != transport.StateEstablished {
		return nil, errors.New("lquic client: preferred address requires an established connection")
	}
	peer, _ := udp.RemoteAddr().(*net.UDPAddr)
	params, ok := conn.PeerTransportParameters()
	if !ok || !params.HasPreferredAddress {
		return nil, ErrNoPreferredAddress
	}
	return selectPreferredAddress(params.PreferredAddress, peer)
}

func selectPreferredAddress(value []byte, original *net.UDPAddr) (*net.UDPAddr, error) {
	if len(value) < 42 || value[24] == 0 || value[24] > 20 || len(value) != 41+int(value[24]) {
		return nil, ErrNoPreferredAddress
	}
	ipv4 := &net.UDPAddr{IP: append(net.IP(nil), value[:4]...), Port: int(binary.BigEndian.Uint16(value[4:6]))}
	ipv6 := &net.UDPAddr{IP: append(net.IP(nil), value[6:22]...), Port: int(binary.BigEndian.Uint16(value[22:24]))}
	candidates := []*net.UDPAddr{ipv4, ipv6}
	if original != nil && original.IP.To4() == nil {
		candidates[0], candidates[1] = ipv6, ipv4
	}
	for _, a := range candidates {
		if a.Port == 0 || a.IP.IsUnspecified() || a.IP.IsMulticast() || a.IP.Equal(net.IPv4bcast) ||
			(a == ipv6 && a.IP.To4() != nil) || (original != nil && a.IP.Equal(original.IP) && a.Port == original.Port) {
			continue
		}
		return a, nil
	}
	return nil, ErrNoPreferredAddress
}

// MigrateToPreferredAddress waits for handshake confirmation and validates the
// advertised path before switching application traffic to the new server.
func (c *Client) MigrateToPreferredAddress(ctx context.Context) error {
	conn, err := c.Conn()
	if err != nil {
		return err
	}
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for !conn.HandshakeConfirmed() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-conn.Done():
			if err := conn.Err(); err != nil {
				return err
			}
			return net.ErrClosed
		case <-ticker.C:
		}
	}
	addr, err := c.PreferredAddress()
	if err != nil {
		return err
	}
	return c.migrateTo(ctx, nil, addr)
}
