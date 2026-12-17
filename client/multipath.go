package client

import (
	"context"
	"errors"
	"net"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/multipath"
)

// AddPath validates an additional socket to the connected server. The path
// becomes eligible for scheduling only after its challenge is answered.
func (c *Client) AddPath(ctx context.Context, local *net.UDPAddr) (multipath.PathID, error) {
	conn, err := c.Conn()
	if err != nil {
		return 0, err
	}
	if !conn.MultipathNegotiated() {
		return 0, multipath.ErrUnsupported
	}
	udp, err := net.DialUDP("udp", local, net.UDPAddrFromAddrPort(conn.ActivePath().Remote))
	if err != nil {
		return 0, err
	}
	socket := udpio.NewWithBuffers(udp, c.config.QUICConfig.UDPReadBuffer, c.config.QUICConfig.UDPWriteBuffer)
	path := socketPath(socket)
	c.mu.Lock()
	if c.closed || c.sockets[path] != nil {
		c.mu.Unlock()
		_ = socket.Close()
		return 0, multipath.ErrNoPath
	}
	c.sockets[path] = socket
	c.mu.Unlock()
	var id multipath.PathID
	keep := false
	defer func() {
		if keep {
			return
		}
		if id != 0 {
			_ = conn.ClosePath(id, 0)
		}
		c.removeSocket(path, socket)
	}()
	ticker := time.NewTicker(4 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if id == 0 && conn.HandshakeConfirmed() {
			id, err = conn.StartAdditionalPath(path)
			if err == nil {
				go c.packetLoop(c.ctx, socket, conn)
			} else if !errors.Is(err, transport.ErrNoSpareCID) {
				return 0, err
			}
		}
		if id != 0 {
			for _, pi := range conn.Paths() {
				if pi.ID != id {
					continue
				}
				switch pi.State {
				case multipath.PathValidated, multipath.PathBackup:
					keep = true
					return id, nil
				case multipath.PathAbandoned:
					return 0, multipath.ErrNoPath
				}
			}
		}
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-conn.Done():
			return 0, net.ErrClosed
		case <-ticker.C:
		}
	}
}

func (c *Client) removeSocket(path transport.Path, s *udpio.Socket) {
	c.mu.Lock()
	if c.sockets[path] == s {
		delete(c.sockets, path)
	}
	c.mu.Unlock()
	_ = s.Close()
}
