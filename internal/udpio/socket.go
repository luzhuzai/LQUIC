// Package udpio preserves UDP datagram boundaries and per-packet ECN bits
// across ordinary sockets and Linux UDP segmentation and receive offload.
package udpio

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
)

// Socket wraps a UDP connection. It must remain with the same connection for
// the socket lifetime, because one receive can leave more GRO segments queued.
// Concurrent writes are safe. Use a single reader.
type Socket struct {
	rx        receiver
	raw       syscall.RawConn
	noVector  atomic.Bool
	Discovery bool
	*net.UDPConn
	ecn, gso           atomic.Bool
	gro                bool
	lastRemote, remote *net.UDPAddr
	Buffers            BufferStats
	pending, scratch   []byte
	pendingAddr        *net.UDPAddr
	pendingMark        uint8
	segment            int
}

// New enables optional kernel capabilities independently. Unsupported sockets
// continue to operate without ECN and offloads.
func New(conn *net.UDPConn) *Socket {
	return NewWithBuffers(conn, 0, 0)
}

// BufferStats reports kernel values in bytes. Some kernels include
// accounting overhead. A zero observation means the query was unavailable.
type BufferStats struct {
	ReadRequested, WriteRequested     int
	ReadActual, WriteActual           int
	ReadError, WriteError, QueryError string
}

// NewWithBuffers changes only this endpoint. A negative value preserves
// the OS setting. Zero requests a larger receive buffer when needed.
func NewWithBuffers(conn *net.UDPConn, read, write int) *Socket {
	s := &Socket{UDPConn: conn}
	s.remote, _ = conn.RemoteAddr().(*net.UDPAddr)
	s.configure()
	s.setupReceiver()
	b := &s.Buffers
	autoRead := read == 0
	if autoRead {
		if r, _, err := s.bufferSizes(); err == nil && r < 4<<20 {
			read = 4 << 20
		}
	}
	b.ReadRequested, b.WriteRequested = max(0, read), max(0, write)
	if read > 0 {
		if err := conn.SetReadBuffer(read); err != nil {
			b.ReadError = err.Error()
		}
	}
	if write > 0 {
		if err := conn.SetWriteBuffer(write); err != nil {
			b.WriteError = err.Error()
		}
	}
	r, w, err := s.bufferSizes()
	if autoRead && err == nil && r > 0 && r < read && b.ReadError == "" && s.expandReceiveQueue(read) {
		r, w, err = s.bufferSizes()
	}
	b.ReadActual, b.WriteActual = r, w
	if err != nil {
		b.QueryError = err.Error()
	}
	return s
}

func (s *Socket) CanECN() bool { return s.ecn.Load() }
func (s *Socket) CanGSO() bool { return s.gso.Load() }
func (s *Socket) CanGRO() bool { return s.gro }

// ReadFromUDP returns one complete datagram. The returned ECN value is the
// low two bits of the IP traffic class (0 if unavailable). The caller
// must treat the returned address as read-only.
func (s *Socket) ReadFromUDP(dst []byte) (int, *net.UDPAddr, uint8, error) {
	if len(s.pending) > 0 {
		return s.nextSegment(dst)
	}
	buf := dst
	if s.gro && len(dst) < 65535 {
		// Keep one private receive buffer so pending GRO segments can
		// borrow it until consumed, even when dst belongs to the caller.
		if s.scratch == nil {
			s.scratch = make([]byte, 65535)
		}
		buf = s.scratch
	}
	n, addr, mark, seg, err := s.receive(buf)
	if err != nil {
		return 0, addr, 0, err
	}
	if seg > 0 && n > seg {
		if s.scratch == nil {
			s.scratch = make([]byte, 65535)
		}
		s.pending = s.scratch[seg:n]
		if &buf[0] != &s.scratch[0] {
			copy(s.pending, buf[seg:n])
		}
		s.pendingAddr, s.pendingMark, s.segment = addr, mark, seg
		n = seg
	}
	if n > len(dst) {
		return 0, addr, mark, io.ErrShortBuffer
	}
	if len(buf) != len(dst) {
		copy(dst, buf[:n])
	}
	return n, addr, mark, nil
}

func (s *Socket) nextSegment(dst []byte) (int, *net.UDPAddr, uint8, error) {
	n := min(s.segment, len(s.pending))
	part := s.pending[:n]
	s.pending = s.pending[n:]
	if n > len(dst) {
		return 0, s.pendingAddr, s.pendingMark, io.ErrShortBuffer
	}
	return copy(dst, part), s.pendingAddr, s.pendingMark, nil
}

// WriteToUDP sends one datagram. Pass nil as the destination on a connected
// socket. QUIC senders may originate ECT(0) or ECT(1), never CE.
func (s *Socket) WriteToUDP(payload []byte, addr *net.UDPAddr, ecn uint8) (int, error) {
	return s.writeToUDP(payload, addr, ecn, false)
}

func (s *Socket) writeToUDP(payload []byte, addr *net.UDPAddr, ecn uint8, try bool) (int, error) {
	if len(payload) > 0 && ecn != 0 && ecn < 3 && s.CanECN() {
		n, err := s.writeMsg(payload, addr, ecn, 0, try)
		if n > 0 || err == nil || !unsupported(err) {
			return n, err
		}
		s.ecn.Store(false)
	}
	if try && s.raw != nil {
		return s.writeMsg(payload, addr, 0, 0, true)
	}
	if addr == nil {
		return s.UDPConn.Write(payload)
	}
	return s.UDPConn.WriteToUDP(payload, addr)
}

// WriteBatch preserves input order, the destination, and ECN marking. The
// result counts complete datagrams so a caller can retry an unsent tail.
func (s *Socket) WriteBatch(packets [][]byte, addr *net.UDPAddr, ecn uint8) (int, error) {
	return s.WriteBatchObserved(packets, addr, ecn, false, nil)
}

// CanTryWrite reports whether a write can skip both the network poller
// and the shared UDPConn write lock. Scoped addresses require Go's zone lookup.
func (s *Socket) CanTryWrite(addr *net.UDPAddr) bool {
	return s.raw != nil && (addr == nil || addr.Zone == "" && addr.IP.To16() != nil)
}

// WriteBatchObserved calls sent(start, end) for each successful syscall.
// With try set, return EAGAIN and the exact prefix sent if a direct
// nonblocking send would block or is unavailable for this destination.
// The caller transfers only the unsent tail to its asynchronous writer.
func (s *Socket) WriteBatchObserved(packets [][]byte, addr *net.UDPAddr, ecn uint8, try bool, sent func(int, int)) (int, error) {
	if try && len(packets) != 0 && !s.CanTryWrite(addr) {
		return 0, syscall.EAGAIN
	}
	if !s.CanECN() || ecn >= 3 {
		ecn = 0
	}
	for done := 0; done < len(packets); {
		tail := packets[done:]
		n, err := s.writeVector(tail, addr, ecn, try)
		if n > 0 && sent != nil {
			sent(done, done+n)
		}
		if err != nil {
			return done + n, err
		} else if n > 0 {
			done += n
			continue
		}
		if s.CanGSO() {
			count, size := batchSize(tail)
			if count > 1 {
				scratch := buffers.Get().(*[65535]byte)
				buf := scratch[:0:size]
				for _, packet := range tail[:count] {
					buf = append(buf, packet...)
				}
				n, err := s.writeMsg(buf, addr, ecn, uint16(len(tail[0])), try)
				buffers.Put(scratch)
				if err == nil && n == size {
					if sent != nil {
						sent(done, done+count)
					}
					done += count
					continue
				}
				if n > 0 {
					return done, io.ErrShortWrite
				}
				// An oversized segment batch can fail even when the first
				// datagram fits. Retry it on its own before reporting a path
				// MTU error. Do not blacklist offload for later small sends.
				if unsupported(err) {
					s.gso.Store(false)
				} else if !errors.Is(err, syscall.EMSGSIZE) {
					return done, err
				}
			}
		}
		n, err = s.writeToUDP(tail[0], addr, ecn, try)
		if err != nil {
			return done, err
		}
		if n != len(tail[0]) {
			return done, io.ErrShortWrite
		}
		if sent != nil {
			sent(done, done+1)
		}
		done++
	}
	return len(packets), nil
}

var buffers = sync.Pool{New: func() any { return new([65535]byte) }}

// UDP_SEGMENT permits a shorter final segment. All earlier datagrams must be
// the same length. A zero-length segment always goes through ordinary UDP.
func batchSize(packets [][]byte) (int, int) {
	if len(packets) == 0 {
		return 0, 0
	}
	seg := len(packets[0])
	count, total := 0, 0
	for _, p := range packets {
		if count == 64 || len(p) == 0 || len(p) > seg || len(p) > 65507-total {
			break
		}
		count++
		total += len(p)
		if len(p) < seg {
			break
		}
	}
	return count, total
}

// EnableDiscovery allows probes only when the kernel can suppress fragmentation.
func (s *Socket) EnableDiscovery() bool {
	raw, err := s.SyscallConn()
	if err != nil {
		return false
	}
	v6 := s.LocalAddr().(*net.UDPAddr).IP.To4() == nil
	ok := false
	err = raw.Control(func(fd uintptr) { ok = setDF(int(fd), v6) })
	return err == nil && ok
}
