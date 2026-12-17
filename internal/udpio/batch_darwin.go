package udpio

import (
	"net"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Darwin's msghdr_x extends msghdr by a size_t. The return value counts
// committed messages, not bytes. Keep the iovecs and all referenced Go
// buffers alive through the kernel call and drop pointers before pooling.
type messageHeader struct {
	unix.Msghdr
	dataLen uint64
}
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
			v.done, _, v.errno = syscall.RawSyscall6(unix.SYS_SENDMSG_X, fd, uintptr(unsafe.Pointer(&v.headers[0])), v.count, 0, 0, 0)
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
	v := vectors.Get().(*sendVector)
	defer func() {
		clear(v.iov[:])
		vectors.Put(v)
	}()
	var h unix.Msghdr
	if addr != nil {
		port := uint16(addr.Port)<<8 | uint16(addr.Port)>>8
		if ip := addr.IP.To4(); ip != nil {
			v.v4 = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Port: port, Addr: [4]byte(ip)}
			h.Name, h.Namelen = &v.v4.Len, unix.SizeofSockaddrInet4
		} else {
			v.v6 = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Port: port, Addr: [16]byte(addr.IP.To16())}
			h.Name, h.Namelen = &v.v6.Len, unix.SizeofSockaddrInet6
		}
	}
	if ecn != 0 {
		dst := addr
		if dst == nil {
			dst = s.remote
		}
		if dst == nil {
			return 0, nil
		}
		level, typ := int32(unix.IPPROTO_IP), int32(unix.IP_TOS)
		if dst.IP.To4() == nil {
			level, typ = unix.IPPROTO_IPV6, unix.IPV6_TCLASS
		}
		oob := appendControl(v.control[:0], level, typ, []byte{ecn, 0, 0, 0})
		h.Control, h.Controllen = &oob[0], uint32(len(oob))
	}
	count := min(len(packets), len(v.headers))
	for i, p := range packets[:count] {
		if len(p) == 0 || len(p) > 65507 {
			return 0, nil
		}
		v.iov[i] = unix.Iovec{Base: &p[0], Len: uint64(len(p))}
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
	if errno := v.errno; errno != 0 {
		if unsupported(errno) || errno == syscall.ENOSYS || errno == syscall.EPERM {
			s.noVector.Store(true)
			return 0, nil
		}
		return 0, errno
	}
	return int(v.done), nil
}
