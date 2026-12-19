package udpio

import (
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	sendMany      = unix.SYS_SENDMMSG
	sendManyFlags = unix.MSG_DONTWAIT
)

// Both sendmmsg and recvmmsg use the Linux mmsghdr layout.
func (v *sendVector) setAddress(h *unix.Msghdr, addr *net.UDPAddr) {
	port := networkPort(addr.Port)
	if ip := addr.IP.To4(); ip != nil {
		v.v4 = unix.RawSockaddrInet4{Family: unix.AF_INET, Port: port, Addr: [4]byte(ip)}
		h.Name, h.Namelen = (*byte)(unsafe.Pointer(&v.v4)), unix.SizeofSockaddrInet4
	} else {
		v.v6 = unix.RawSockaddrInet6{Family: unix.AF_INET6, Port: port, Addr: [16]byte(addr.IP.To16())}
		h.Name, h.Namelen = (*byte)(unsafe.Pointer(&v.v6)), unix.SizeofSockaddrInet6
	}
}
