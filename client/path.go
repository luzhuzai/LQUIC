package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
)

func socketPath(socket *udpio.Socket) transport.Path {
	addr := func(a net.Addr) netip.AddrPort {
		ap := a.(*net.UDPAddr).AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	return transport.Path{Local: addr(socket.LocalAddr()), Remote: addr(socket.RemoteAddr())}
}

// Migrate validates a new local UDP endpoint and moves this connection's
// traffic to it. A nil local address selects a fresh ephemeral port.
func (c *Client) Migrate(ctx context.Context, local *net.UDPAddr) error {
	conn, err := c.Conn()
	if err != nil {
		return err
	}
	path := conn.ActivePath()
	if id, closed := conn.ExtraPath(path); id != 0 && !closed {
		return c.MigratePath(ctx, id, local)
	}
	return c.migrateTo(ctx, local, net.UDPAddrFromAddrPort(path.Remote))
}

func (c *Client) migrateTo(ctx context.Context, local, remote *net.UDPAddr) error {
	conn, err := c.Conn()
	if err != nil {
		return err
	}
	tick := time.NewTicker(3 * time.Millisecond)
	defer tick.Stop()
	wait := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-conn.Done():
			return net.ErrClosed
		case <-tick.C:
			return nil
		}
	}
	for !conn.HandshakeConfirmed() {
		if err = wait(); err != nil {
			return err
		}
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	udp, err := net.DialUDP("udp", local, remote)
	if err != nil {
		return err
	}
	socket := udpio.NewWithBuffers(udp, c.config.QUICConfig.UDPReadBuffer, c.config.QUICConfig.UDPWriteBuffer)
	if c.config.QUICConfig.MaxDatagramSize == 0 && c.config.QUICConfig.Multipath == nil && !socket.EnableDiscovery() {
		conn.DisableMTUDiscovery()
	}
	path := socketPath(socket)
	c.mu.Lock()
	if c.closed || c.migrating || c.sockets[path] != nil {
		c.mu.Unlock()
		_ = udp.Close()
		return errors.New("lquic client: unavailable migration route")
	}
	c.migrating = true
	old := c.udp
	c.sockets[path] = socket
	c.mu.Unlock()
	// CID advertisements may arrive shortly after HANDSHAKE_DONE.
	for {
		err = conn.StartPathValidation(path)
		if !errors.Is(err, transport.ErrNoSpareCID) {
			break
		}
		if err = wait(); err != nil {
			break
		}
	}
	if err == nil {
		go c.packetLoop(c.ctx, socket, conn)
		for conn.PathPending(path) {
			if err = wait(); err != nil {
				break
			}
		}
		if !conn.AbandonPath(path) {
			err = nil
		} else if err == nil {
			err = errors.New("lquic client: path validation failed")
		}
	}
	c.mu.Lock()
	c.migrating = false
	if c.closed {
		err = net.ErrClosed
	}
	if err == nil {
		c.udp = udp
		for p, s := range c.sockets {
			if s.UDPConn == old {
				delete(c.sockets, p)
			}
		}
	} else {
		delete(c.sockets, path)
	}
	c.mu.Unlock()
	if err == nil {
		_ = old.Close()
	} else {
		_ = udp.Close()
	}
	return err
}

// One reader per live path. Serializing queue drain with writes preserves
// packet order even during the overlap between old and new sockets.
func (c *Client) flush(conn *transport.Connection) error {
	c.writer.Lock()
	defer c.writer.Unlock()
	packets := conn.DrainPathDatagrams()
	defer transport.ReleaseBatch(conn, packets)
	return c.writeBatch(conn, packets)
}

func (c *Client) writeBatch(conn *transport.Connection, packets []transport.OutboundDatagram) error {
	for len(packets) > 0 {
		path, ecn := packets[0].Path, packets[0].ECN
		var storage [32][]byte
		group := storage[:1]
		group[0] = packets[0].Data
		for i := 1; i < len(packets) && packets[i].Path == path && packets[i].ECN == ecn; i++ {
			group = append(group, packets[i].Data)
		}
		c.mu.Lock()
		socket := c.sockets[path]
		c.mu.Unlock()
		if socket != nil {
			var start time.Time
			if conn.PerformanceEnabled() {
				start = time.Now()
			}
			done, err := socket.WriteBatch(group, nil, ecn)
			if !start.IsZero() {
				conn.RecordSocketWrite(time.Since(start))
			}
			if err != nil {
				if errors.Is(err, syscall.EMSGSIZE) && done < len(group) && conn.PacketTooLarge(path, len(group[done])) {
					packets = packets[done+1:]
					continue
				}
				if !retireBrokenSocket(conn, path) {
					return fmt.Errorf("lquic client: UDP write: %w", err)
				}
			}
		}
		packets = packets[len(group):]
	}
	return nil
}

type udpInput struct {
	socket *udpio.Socket
	path   *transport.Path // immutable for this socket reader
	buf    []byte
	ecn    uint8
	err    error
}

func (c *Client) packetLoop(ctx context.Context, socket *udpio.Socket, conn *transport.Connection) {
	path := socketPath(socket)
	for ctx.Err() == nil {
		buf, _, ecn, err := socket.ReadDatagram()
		select {
		case c.input <- udpInput{socket, &path, buf, ecn, err}:
		case <-ctx.Done():
			udpio.ReleaseDatagram(buf)
			return
		case <-conn.Done():
			udpio.ReleaseDatagram(buf)
			return
		}
		if err != nil {
			return
		}
	}
}

func (c *Client) drive(ctx context.Context, conn *transport.Connection) {
	sched := transport.NewScheduler()
	defer sched.Stop()
	defer func() {
		// An idle timeout or peer close also ends the blocking socket reads.
		if conn.State() == transport.StateClosed {
			_ = c.Close()
		}
	}()
	sched.Attach(conn, "")
	defer sched.Detach(conn)
	for ctx.Err() == nil {
		ready, _, timer := sched.Next(time.Now())
		if ready != nil && len(c.input) == 0 {
			if err := conn.RunDue(time.Now()); err != nil {
				conn.Close(err)
				return
			}
		} else {
			var in udpInput
			if len(c.input) > 0 {
				in = <-c.input
			} else {
				select {
				case <-ctx.Done():
					return
				case <-timer:
					continue
				case <-sched.Wake():
					continue
				case in = <-c.input:
				}
			}
			start := time.Now()
			for count := 1; ; count++ {
				err := in.err
				if err == nil {
					_, err = sched.Receive(conn, in.buf, *in.path, in.ecn)
				} else if retireBrokenSocket(conn, *in.path) {
					c.removeSocket(*in.path, in.socket)
					err = nil
				} else {
					err = fmt.Errorf("lquic client: UDP read: %w", err)
				}
				udpio.ReleaseDatagram(in.buf)
				if err != nil {
					conn.Close(err)
					return
				}
				if count >= 16 || len(c.input) == 0 || time.Since(start) > 100*time.Microsecond {
					break
				}
				in = <-c.input
			}
			if err := conn.RunDue(time.Now()); err != nil {
				conn.Close(err)
				return
			}
		}
		c.writer.Lock()
		batch := conn.DrainPathDatagrams()
		err := c.writeBatch(conn, batch)
		state, mp := sched.Finish(conn, batch)
		c.writer.Unlock()
		if err != nil {
			conn.Close(err)
			return
		}
		if state == transport.StateClosed {
			return
		}
		if mp {
			c.mu.Lock()
			for path, socket := range c.sockets {
				if _, closed := conn.ExtraPath(path); closed {
					delete(c.sockets, path)
					_ = socket.Close()
				}
			}
			c.mu.Unlock()
		}
	}
}

// A failed socket is fatal only when it carries the last usable route.
// A canceled migration probe must not take its validated predecessor down.
func retireBrokenSocket(conn *transport.Connection, path transport.Path) bool {
	if conn.PathPending(path) && conn.AbandonPath(path) {
		return true
	}
	id, closed := conn.ExtraPath(path)
	if closed || id == 0 && path != conn.ActivePath() {
		return true
	}
	return conn.ClosePath(id, 0) == nil || path != conn.ActivePath()
}
