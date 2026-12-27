//go:build linux && (amd64 || arm64)

package udpio

import (
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// This path only runs within RawConn.Control on a nonblocking UDP socket.
// Keep a datagram's transient headers on the calling stack. The payload
// remains owned by the caller for the duration of the syscall.
func (a *sendAttempt) trySingle(fd uintptr) bool {
	if len(a.data) == 0 || a.addr != nil && a.addr != &a.v4 {
		return false
	}
	var dst unix.RawSockaddrInet4
	var h unix.Msghdr
	if a.addr != nil {
		if a.v4.Port <= 0 || a.v4.Port > 65535 {
			return false
		}
		dst = unix.RawSockaddrInet4{Family: unix.AF_INET, Port: networkPort(a.v4.Port), Addr: a.v4.Addr}
		h.Name = (*byte)(unsafe.Pointer(&dst))
		h.Namelen = unix.SizeofSockaddrInet4
	}
	iov := unix.Iovec{Base: &a.data[0]}
	iov.SetLen(len(a.data))
	h.Iov = &iov
	h.SetIovlen(1)
	if len(a.oob) > 0 {
		h.Control = &a.oob[0]
		h.SetControllen(len(a.oob))
	}
	for {
		n, _, err := syscall.RawSyscall(unix.SYS_SENDMSG, fd, uintptr(unsafe.Pointer(&h)), unix.MSG_DONTWAIT)
		runtime.KeepAlive(a)
		if err == syscall.EINTR {
			continue
		}
		if err != 0 {
			a.n, a.err = 0, err
		} else {
			a.n, a.err = int(n), nil
		}
		return true
	}
}
