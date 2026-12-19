//go:build darwin || linux

package udpio

import (
	"encoding/binary"
	"net"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Each vector describes independent datagrams. The kernel returns the
// committed prefix in messages. Keep caller storage reachable through the
// syscall, then drop payload pointers before returning the vector to the pool.
type sendVector struct {
	headers     [16]messageHeader
	iov         [16]unix.Iovec
	v4          unix.RawSockaddrInet4
	v6          unix.RawSockaddrInet6
	control     [64]byte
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
	// Linux GSO handles an equal-size run with one segment descriptor.
	// Preserve that path and use vectors for mixed sizes or older kernels.
	if s.CanGSO() {
		if count, _ := batchSize(packets[:2]); count > 1 {
			return 0, nil
		}
	}
	if s.raw == nil {
		return 0, nil
	}
	v := vectors.Get().(*sendVector)
	defer func() {
		clear(v.iov[:])
		vectors.Put(v)
	}()
	var h unix.Msghdr
	if addr != nil {
		v.setAddress(&h, addr)
	}
	if ecn != 0 {
		if addr == nil && s.remote == nil {
			return 0, nil
		}
		oob := s.appendSendControl(v.control[:0], addr, ecn, 0)
		h.Control = &oob[0]
		h.SetControllen(len(oob))
	}
	count := min(len(packets), len(v.headers))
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
	return s.vectorResult(v.count, v.done, v.errno)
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
