package client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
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
func (c *Client) flush(conn *transport.Connection) {
	c.writer.Lock()
	defer c.writer.Unlock()
	batch := c.sender.Submit(conn, writeRoute{c}, conn.DrainPathDatagrams())
	transport.ReleaseBatch(conn, batch)
	c.sender.Stop()
}

type writeRoute struct{ *Client }

func (r writeRoute) Destination(path transport.Path) (*udpio.Socket, *net.UDPAddr, error) {
	r.mu.Lock()
	socket := r.sockets[path]
	r.mu.Unlock()
	return socket, nil, nil
}

func (writeRoute) WriteError(conn *transport.Connection, path transport.Path, err error) error {
	if retireBrokenSocket(conn, path) {
		return nil
	}
	return fmt.Errorf("lquic client: UDP write: %w", err)
}

// Keep the socket and route once per reader, not once per queue slot.
// A terminal read error gets a separate source so previously queued packets
// still describe successful reads, even after the socket is retired.
type udpSource struct {
	socket *udpio.Socket
	path   transport.Path
	err    error
}

type udpInput struct {
	*udpSource
	buf []byte
	ecn uint8
}

// Give each packet to the driver immediately. Only a saturated queue
// or a closing connection needs the three-channel select. Done can close
// while the driver is still processing the closing period, so preserve
// the original send/cancel arbitration in that case.
func enqueueInput(input chan<- udpInput, in udpInput, canceled, closed <-chan struct{}) bool {
	select {
	case <-canceled:
		return false
	default:
	}
	select {
	case <-closed:
	default:
		select {
		case input <- in:
			return true
		default:
		}
	}
	select {
	case input <- in:
		return true
	case <-canceled:
	case <-closed:
	}
	return false
}

// Register once per loop. Migration can start another reader concurrently
// with Close, and the driver can itself call Close, so do not wait for loops
// or close the channel. Only the last user may discard abandoned datagrams.
func (c *Client) beginInput() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return false
	}
	c.inputUsers++
	return true
}

func (c *Client) endInput() {
	c.mu.Lock()
	c.inputUsers--
	c.releaseInputLocked()
	c.mu.Unlock()
}

func (c *Client) releaseInputLocked() {
	if !c.closed || c.inputUsers != 0 {
		return
	}
	for len(c.input) > 0 {
		udpio.ReleaseDatagram((<-c.input).buf)
	}
	c.input = nil
}

func (c *Client) packetLoop(ctx context.Context, socket *udpio.Socket, conn *transport.Connection) {
	if !c.beginInput() {
		return
	}
	defer c.endInput()
	source := &udpSource{socket: socket, path: socketPath(socket)}
	canceled, closed := ctx.Done(), conn.Done()
	for ctx.Err() == nil {
		buf, _, ecn, err := socket.ReadDatagram()
		if err != nil {
			source = &udpSource{socket: socket, path: source.path, err: err}
		}
		if !enqueueInput(c.input, udpInput{source, buf, ecn}, canceled, closed) {
			udpio.ReleaseDatagram(buf)
			return
		}
		if err != nil {
			return
		}
	}
}

func (c *Client) drive(ctx context.Context, conn *transport.Connection) {
	if !c.beginInput() {
		return
	}
	defer c.endInput()
	sched := transport.NewScheduler()
	defer sched.Stop()
	defer func() {
		// An idle timeout or peer close also ends the blocking socket reads.
		if conn.State() == transport.StateClosed {
			_ = c.Close()
		}
	}()
	input := c.input
	sched.TryDispatch = func(conn *transport.Connection, _ string, st *transport.Stream) bool {
		if len(input) != 0 || !c.writer.TryLock() {
			return false
		}
		defer c.writer.Unlock()
		if ctx.Err() != nil || c.sender.Pending() {
			return false
		}
		_, batch, ok := sched.TryCompose(conn, st)
		if !ok {
			return false
		}
		batch = c.sender.Submit(conn, writeRoute{c}, batch)
		sched.FinishDispatch(conn, batch)
		return true
	}
	sched.Attach(conn, "")
	defer sched.Detach(conn)
	for ctx.Err() == nil {
		// RunDue checks deadlines after every bounded input turn. With
		// a packet already queued, this sole consumer cannot sleep, so
		// avoid arming a timer (including the Linux short ACK clock).
		var ready *transport.Connection
		var timer <-chan time.Time
		if len(c.input) == 0 {
			ready, _, timer = sched.Next(time.Now())
		}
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
					_, err = sched.Receive(conn, in.buf, in.path, in.ecn)
				} else if retireBrokenSocket(conn, in.path) {
					c.removeSocket(in.path, in.socket)
					err = nil
				} else {
					err = fmt.Errorf("lquic client: UDP read: %w", err)
				}
				udpio.ReleaseDatagram(in.buf)
				if err != nil {
					conn.Close(err)
					return
				}
				// Drain up to two ordinary receive batches when already
				// queued. Never wait to fill a batch or postpone timer work.
				if count >= 32 || len(c.input) == 0 || time.Since(start) > 100*time.Microsecond {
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
		if ctx.Err() != nil {
			c.writer.Unlock()
			return
		}
		batch := c.sender.Submit(conn, writeRoute{c}, conn.DrainPathDatagrams())
		state, mp := sched.Finish(conn, batch)
		c.writer.Unlock()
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
