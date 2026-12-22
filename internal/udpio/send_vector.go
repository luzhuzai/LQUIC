//go:build darwin || linux

package udpio

import (
	"encoding/binary"
	"io"
	"net"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Limit the extra control storage for runs separated by short STREAM
// tails or piggybacked ACKs. All messages share the existing 64 iovecs.
const maxGSOMessages = 4

// Each vector describes independent datagrams. The kernel returns the
// committed prefix in messages. Keep caller storage reachable through the
// syscall, then drop payload pointers before returning the vector to the pool.
type sendVector struct {
	headers     [16]messageHeader
	iov         [64]unix.Iovec // up to 64 segments in one UDP_SEGMENT message
	v4          unix.RawSockaddrInet4
	v6          unix.RawSockaddrInet6
	control     [maxGSOMessages][64]byte
	sizes       [maxGSOMessages]uint16
	count, done uintptr
	errno       syscall.Errno
	try         func(uintptr)
	write       func(uintptr) bool
}

var vectors = sync.Pool{New: func() any {
	v := new(sendVector)
	v.write = func(fd uintptr) bool {
		for {
			v.done, _, v.errno = syscall.RawSyscall6(sendMany, fd, uintptr(unsafe.Pointer(&v.headers[0])), v.count, sendManyFlags, 0, 0)
			if v.errno != syscall.EINTR {
				return v.errno != syscall.EAGAIN
			}
		}
	}
	v.try = func(fd uintptr) { v.write(fd) }
	return v
}}

func (s *Socket) writeVector(packets [][]byte, addr *net.UDPAddr, ecn uint8, try bool) (int, error) {
	if len(packets) < 2 || s.noVector.Load() {
		return 0, nil
	}
	if addr != nil && (addr.Zone != "" || addr.Port <= 0 || addr.Port > 65535 || addr.IP.To16() == nil || (addr.IP.To4() == nil) != (s.LocalAddr().(*net.UDPAddr).IP.To4() == nil)) {
		return 0, nil
	}
	if s.raw == nil {
		return 0, nil
	}
	count := min(len(packets), len(sendVector{}.headers))
	var seg uint16
	var total int
	if s.CanGSO() {
		if n, size := batchSize(packets); n > 1 {
			count, total, seg = n, size, uint16(len(packets[0]))
		}
	}
	v := vectors.Get().(*sendVector)
	defer func() {
		clear(v.iov[:count])
		vectors.Put(v)
	}()
	var h unix.Msghdr
	if addr != nil {
		v.setAddress(&h, addr)
	}
	if ecn != 0 || seg != 0 {
		if addr == nil && s.remote == nil {
			return 0, nil
		}
		oob := s.appendSendControl(v.control[0][:0], addr, ecn, seg)
		h.Control = &oob[0]
		h.SetControllen(len(oob))
	}
	if seg != 0 {
		v.gather(h, packets[:count])
		v.sizes[0] = uint16(total)
		if len(packets)-count >= 2 {
			count = v.extendGSO(s, h, addr, ecn, packets, count)
		}
	} else {
		for i, p := range packets[:count] {
			if len(p) == 0 || len(p) > 65507 {
				return 0, nil
			}
			v.iov[i].Base = &p[0]
			v.iov[i].SetLen(len(p))
			h.Iov, h.Iovlen = &v.iov[i], 1
			v.headers[i] = messageHeader{Msghdr: h}
		}
		v.count = uintptr(count)
	}
	var err error
	if try {
		err = s.raw.Control(v.try)
	} else {
		err = s.raw.Write(v.write)
	}
	runtime.KeepAlive(v)
	if err != nil {
		return 0, err
	}
	if seg != 0 {
		// A positive sendmmsg result commits whole GSO messages. On
		// first-message failure keep the existing contiguous fallback
		// and per-socket GSO and path MTU policy.
		if v.errno == syscall.EMSGSIZE || v.errno != 0 && unsupported(v.errno) {
			return 0, nil
		}
		if v.errno == 0 {
			return v.gsoResult()
		}
	}
	return s.vectorResult(v.count, v.done, v.errno)
}

// gather builds one message over nonempty packet slices validated by
// batchSize. The kernel copies the iovecs directly into the segmented UDP
// packet. No extra 64 KiB application buffer is needed while sending.
func (v *sendVector) gather(h unix.Msghdr, packets [][]byte) {
	for i, p := range packets {
		v.iov[i].Base = &p[0]
		v.iov[i].SetLen(len(p))
	}
	h.Iov = &v.iov[0]
	h.SetIovlen(len(packets))
	v.headers[0] = messageHeader{Msghdr: h}
	v.count = 1
}

// extendGSO puts consecutive independently segmentable runs in one syscall.
// A shorter last datagram terminates just its own message. Leave singletons
// to the ordinary vector path, which can send them together.
func (v *sendVector) extendGSO(s *Socket, h unix.Msghdr, addr *net.UDPAddr, ecn uint8, packets [][]byte, used int) int {
	packets = packets[:min(len(packets), len(v.iov))]
	for v.count < maxGSOMessages && len(packets)-used >= 2 {
		n, size := batchSize(packets[used:])
		if n < 2 {
			break
		}
		i := v.count
		oob := s.appendSendControl(v.control[i][:0], addr, ecn, uint16(len(packets[used])))
		h.Control = &oob[0]
		h.SetControllen(len(oob))
		h.Iov = &v.iov[used]
		h.SetIovlen(n)
		for j, p := range packets[used : used+n] {
			v.iov[used+j].Base = &p[0]
			v.iov[used+j].SetLen(len(p))
		}
		v.headers[i] = messageHeader{Msghdr: h}
		v.sizes[i] = uint16(size)
		v.count++
		used += n
	}
	return used
}

// Translate the kernel's committed message prefix back to datagrams so a
// partial send can retry the exact suffix, including after EAGAIN.
func (v *sendVector) gsoResult() (int, error) {
	if v.done == 0 || v.done > v.count {
		return 0, syscall.EIO
	}
	done := 0
	for i := uintptr(0); i < v.done; i++ {
		if int(v.headers[i].dataLen) != int(v.sizes[i]) {
			return done, io.ErrShortWrite
		}
		done += int(v.headers[i].Iovlen)
	}
	return done, nil
}

func (s *Socket) vectorResult(count, done uintptr, errno syscall.Errno) (int, error) {
	if errno != 0 {
		if unsupported(errno) || errno == syscall.ENOSYS || errno == syscall.EPERM {
			s.noVector.Store(true)
			return 0, nil
		}
		return 0, errno
	}
	if done == 0 || done > count {
		return 0, syscall.EIO
	}
	return int(done), nil
}

func networkPort(port int) uint16 {
	var buf [2]byte
	binary.BigEndian.PutUint16(buf[:], uint16(port))
	return binary.NativeEndian.Uint16(buf[:])
}
