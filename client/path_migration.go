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

// MigratePath changes the local UDP address of an established path. Paths
// retain their packet number space and scheduling preference. A nil local
// address chooses a fresh ephemeral port.
func (c *Client) MigratePath(ctx context.Context, id multipath.PathID, local *net.UDPAddr) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	conn, err := c.Conn()
	if err != nil {
		return err
	}
	if id == 0 {
		if conn.MultipathNegotiated() {
			if _, ok := conn.PathForID(0); !ok {
				return multipath.ErrNoPath
			}
		}
		return c.migrateTo(ctx, local, net.UDPAddrFromAddrPort(conn.ActivePath().Remote))
	}
	if !conn.MultipathNegotiated() {
		return multipath.ErrUnsupported
	}
	old, ok := conn.PathForID(id)
	if !ok {
		return multipath.ErrNoPath
	}
	udp, err := net.DialUDP("udp", local, net.UDPAddrFromAddrPort(old.Remote))
	if err != nil {
		return err
	}
	socket := udpio.NewWithBuffers(udp, c.config.QUICConfig.UDPReadBuffer, c.config.QUICConfig.UDPWriteBuffer)
	path := socketPath(socket)
	c.mu.Lock()
	prev := c.sockets[old]
	if c.closed || prev == nil || c.sockets[path] != nil {
		c.mu.Unlock()
		_ = socket.Close()
		return multipath.ErrNoPath
	}
	c.sockets[path] = socket
	c.mu.Unlock()
	keep := false
	defer func() {
		if !keep {
			c.removeSocket(path, socket)
		}
	}()
	ticker := time.NewTicker(3 * time.Millisecond)
	defer ticker.Stop()
	wait := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-conn.Done():
			return net.ErrClosed
		case <-ticker.C:
			return nil
		}
	}
	// Spare CIDs can arrive shortly after validation of the original tuple.
	for {
		if current, ok := conn.PathForID(id); !ok || current != old {
			return multipath.ErrNoPath
		}
		err = conn.StartAdditionalPathMigration(id, path)
		if !errors.Is(err, transport.ErrNoSpareCID) {
			break
		}
		if err = wait(); err != nil {
			return err
		}
	}
	if err != nil {
		return err
	}
	go c.packetLoop(c.ctx, socket, conn)
	for conn.PathPending(path) {
		if err = wait(); err != nil {
			break
		}
	}
	// Resolve cancellation racing with a valid response under the same
	// transport lock as the tuple change. Never close an already promoted socket.
	if conn.AbandonPath(path) {
		if err != nil {
			return err
		}
		return errors.New("lquic client: additional path migration failed")
	}
	c.mu.Lock()
	if c.udp == prev.UDPConn {
		c.udp = udp
	}
	keep = !c.closed
	c.mu.Unlock()
	c.removeSocket(old, prev)
	if !keep {
		return net.ErrClosed
	}
	return nil
}
