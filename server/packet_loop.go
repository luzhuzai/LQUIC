package server

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
)

type udpInput struct {
	socket *udpio.Socket
	buffer []byte
	remote *net.UDPAddr
	ecn    uint8
}

func (s *Server) readPackets(ctx context.Context, socket *udpio.Socket) {
	for ctx.Err() == nil {
		buf, remote, ecn, err := socket.ReadDatagram()
		if err != nil {
			udpio.ReleaseDatagram(buf)
			if ctx.Err() == nil {
				s.mu.Lock()
				s.readErr = fmt.Errorf("lquic server: UDP read: %w", err)
				s.mu.Unlock()
				_ = s.Close()
			}
			return
		}
		in := udpInput{socket, buf, remote, ecn}
		if len(s.workers) > 1 {
			s.dispatch(in)
			continue
		}
		select {
		case s.workers[0].input <- in:
		case <-ctx.Done():
			udpio.ReleaseDatagram(buf)
			return
		}
	}
}

func (s *Server) runWorker(ctx context.Context, w *packetWorker) {
	input := w.input
	defer w.scheduler.Stop()
	defer func() {
		w.sendMu.Lock()
		w.sender.Stop()
		w.sendMu.Unlock()
	}()
	for ctx.Err() == nil {
		conn, key, timer := w.scheduler.Next(time.Now())
		if conn != nil {
			s.mu.Lock()
			e := s.active[key]
			s.mu.Unlock()
			if e.conn != conn {
				continue
			}
			if err := conn.RunDue(time.Now()); err != nil {
				conn.Close(err)
			}
			s.flushPeer(key, e)
			if len(input) > 0 {
				s.receiveBatch(w, <-input)
			}
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-timer:
			continue
		case <-w.scheduler.Wake():
			continue
		case in := <-input:
			s.receiveBatch(w, in)
		}
	}
}

func (s *Server) receiveBatch(w *packetWorker, in udpInput) {
	input := w.input
	var current peerConn
	var key string
	flush := func() {
		if current.conn == nil {
			return
		}
		if err := current.conn.RunDue(time.Now()); err != nil {
			current.conn.Close(err)
		}
		s.flushPeer(key, current)
		current = peerConn{}
	}
	// Under pressure drain more already queued input per scheduler turn.
	// Retain the wall-clock cap so timers and application writes get a turn.
	limit := 16
	if len(s.workers) > 1 && len(input) >= cap(input)/2 {
		limit = 64
	}
	start := time.Now()
	for count := 1; ; count++ {
		data := in.buffer
		var peer peerConn
		var primary string
		if len(data) >= 1+s.cidLen && data[0]&0xc0 == 0x40 {
			s.mu.Lock()
			if route, ok := s.routes[string(data[1:1+s.cidLen])]; ok {
				primary, peer = route, s.active[route]
			}
			s.mu.Unlock()
		}
		if current.conn != peer.conn {
			flush()
		}
		if peer.conn == nil {
			s.handleDatagramOn(w, in.socket.UDPConn, data, in.remote, in.ecn)
		} else if peer.worker == w {
			// Drop stale packets if a CID was reassigned to another worker.
			key, current = primary, peer
			path := transport.Path{Local: localEndpoint(in.socket.UDPConn), Remote: addrPort(in.remote)}
			received, err := w.scheduler.Receive(peer.conn, data, path, in.ecn)
			if !received {
				s.detectResetOn(in.socket.UDPConn, data, in.remote)
			}
			if err != nil {
				peer.conn.Close(err)
			}
		}
		w.release(in)
		if count >= limit || len(input) == 0 || time.Since(start) >= 100*time.Microsecond {
			break
		}
		in = <-input
	}
	flush()
}

func (s *Server) flushPeer(key string, entry peerConn) {
	w := entry.worker
	w.sendMu.Lock()
	defer w.sendMu.Unlock()
	s.flushPeerLocked(key, entry)
}

func (s *Server) flushPeerLocked(key string, entry peerConn) {
	w := entry.worker
	if s.ctx.Err() != nil {
		return
	}
	// Only the transport can promote a path, after checking the peer's
	// PATH_RESPONSE and the packet numbers of non-probing traffic.
	active, packets := w.scheduler.Drain(entry.conn)
	if socket := s.sockets[active.Local]; socket != nil && active.Remote.IsValid() &&
		(entry.udp != socket.UDPConn || addrPort(entry.addr) != active.Remote) {
		entry.udp = socket.UDPConn
		entry.addr = net.UDPAddrFromAddrPort(active.Remote)
		s.mu.Lock()
		if current, live := s.active[key]; live && current.peerState == entry.peerState {
			s.active[key] = entry
		}
		s.mu.Unlock()
	}
	batch := w.sender.Submit(entry.conn, writeRoute{s, active, entry.addr}, packets)
	if state, _ := w.scheduler.Finish(entry.conn, batch); state == transport.StateClosed {
		s.removeConnection(entry.peerState)
	}
}

type writeRoute struct {
	server *Server
	active transport.Path
	addr   *net.UDPAddr
}

func (r writeRoute) Destination(path transport.Path) (*udpio.Socket, *net.UDPAddr, error) {
	socket := r.server.sockets[path.Local]
	if socket == nil || !path.Remote.IsValid() {
		return nil, nil, fmt.Errorf("lquic server: no UDP route for path %v", path)
	}
	addr := r.addr
	if path != r.active {
		addr = net.UDPAddrFromAddrPort(path.Remote)
	}
	return socket, addr, nil
}

func (r writeRoute) WriteError(conn *transport.Connection, path transport.Path, err error) error {
	// A later migration may have retired this queued batch's route.
	if path != r.active || path != conn.ActivePath() {
		return nil
	}
	return fmt.Errorf("lquic server: UDP write: %w", err)
}
