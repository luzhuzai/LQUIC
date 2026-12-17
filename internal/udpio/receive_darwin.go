package udpio

import (
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A nonblocking recvmsg_x returns all immediately available datagrams,
// up to this limit. Reserve room for full-sized UDP datagrams, including
// non-QUIC traffic. No receive storage stays on a socket sleeping in poll.
const readBatch = 8

type receiveVector struct {
	headers [readBatch]messageHeader
	iov     [readBatch]unix.Iovec
	addr    [readBatch]unix.RawSockaddrInet4
	control [readBatch][128]byte
	data    [][65535]byte
}

func newReceiveVector(count int) *receiveVector {
	v := &receiveVector{data: make([][65535]byte, count)}
	for i := range v.data {
		v.iov[i] = unix.Iovec{Base: &v.data[i][0], Len: uint64(len(v.data[i]))}
	}
	return v
}

// Share a full batch across collections. A concurrent reader can still
// make progress with a single full-size datagram while it is in use.
var receiveVectors = sync.Pool{New: func() any { return newReceiveVector(1) }}
var spareVector atomic.Pointer[receiveVector]
var initVector sync.Once

func releaseVector(v *receiveVector) {
	if len(v.data) == readBatch {
		spareVector.Store(v)
	} else {
		receiveVectors.Put(v)
	}
}

type receivedPacket struct {
	data []byte
	addr *net.UDPAddr
	mark uint8
	err  error
}

type receiver struct {
	ready      [readBatch]receivedPacket
	raw        syscall.RawConn
	read       func(uintptr) bool
	batch      *receiveVector
	pos, count int
	errno      syscall.Errno
}

func (r *receiver) recv(fd uintptr) bool {
	initVector.Do(func() { spareVector.Store(newReceiveVector(readBatch)) })
	v := spareVector.Swap(nil)
	if v == nil {
		v = receiveVectors.Get().(*receiveVector)
	}
	for {
		for i := range v.data {
			v.headers[i] = messageHeader{Msghdr: unix.Msghdr{Name: &v.addr[i].Len, Namelen: unix.SizeofSockaddrInet4, Iov: &v.iov[i], Iovlen: 1, Control: &v.control[i][0], Controllen: uint32(len(v.control[i]))}}
		}
		n, _, err := syscall.RawSyscall6(unix.SYS_RECVMSG_X, fd, uintptr(unsafe.Pointer(&v.headers[0])), uintptr(len(v.data)), unix.MSG_DONTWAIT, 0, 0)
		runtime.KeepAlive(v)
		if err == syscall.EINTR {
			continue
		}
		r.errno = err
		if err != 0 {
			releaseVector(v)
			return err != syscall.EAGAIN
		}
		if n == 0 || n > uintptr(len(v.data)) {
			releaseVector(v)
			r.errno = syscall.EIO
			return true
		}
		r.batch, r.pos, r.count = v, 0, int(n)
		return true
	}
}

func (s *Socket) setupReceiver() {
	if s.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		return
	}
	if raw, e := s.SyscallConn(); e == nil {
		s.rx.raw = raw
		s.rx.read = s.rx.recv
	}
}

func (s *Socket) receive(buf []byte) (int, *net.UDPAddr, uint8, int, error) {
	data, addr, mark, ok, err := s.readVectorDatagram()
	if !ok {
		return s.receiveMsg(buf)
	}
	if err != nil {
		return 0, addr, mark, 0, err
	}
	defer ReleaseDatagram(data)
	if len(data) > len(buf) {
		return 0, addr, mark, 0, io.ErrShortBuffer
	}
	return copy(buf, data), addr, mark, 0, nil
}

func (s *Socket) readVectorDatagram() ([]byte, *net.UDPAddr, uint8, bool, error) {
	r := &s.rx
	if r.raw == nil {
		return nil, nil, 0, false, nil
	}
	if r.pos == r.count {
		if err := r.raw.Read(r.read); err != nil {
			return nil, nil, 0, true, err
		}
		if r.errno != 0 {
			if unsupported(r.errno) || r.errno == syscall.ENOSYS || r.errno == syscall.EPERM {
				r.raw = nil
				return nil, nil, 0, false, nil
			}
			return nil, nil, 0, true, r.errno
		}
		// Immediately return the shared vector even if the socket is closed
		// or the application stops reading in the middle of a batch.
		for i := 0; i < r.count; i++ {
			r.ready[i] = s.copyVectorPacket(r.batch, i)
		}
		releaseVector(r.batch)
		r.batch = nil
	}
	p := r.ready[r.pos]
	r.ready[r.pos] = receivedPacket{}
	r.pos++
	return p.data, p.addr, p.mark, true, p.err
}

func (s *Socket) copyVectorPacket(v *receiveVector, i int) receivedPacket {
	h, a := v.headers[i], v.addr[i]
	if h.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || h.Controllen > uint32(len(v.control[i])) || h.dataLen > uint64(len(v.data[i])) {
		return receivedPacket{err: io.ErrShortBuffer}
	}
	if a.Family != unix.AF_INET || h.Namelen != unix.SizeofSockaddrInet4 {
		return receivedPacket{err: syscall.EINVAL}
	}
	ap := netip.AddrPortFrom(netip.AddrFrom4(a.Addr), a.Port<<8|a.Port>>8)
	if s.lastRemote == nil || s.lastRemote.AddrPort() != ap {
		s.lastRemote = net.UDPAddrFromAddrPort(ap)
	}
	mark, _ := parseControl(v.control[i][:h.Controllen])
	return receivedPacket{data: CopyDatagram(v.data[i][:h.dataLen]), addr: s.lastRemote, mark: mark}
}
