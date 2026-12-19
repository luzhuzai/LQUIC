package udpio

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	sendMany      = unix.SYS_SENDMSG_X
	sendManyFlags = 0
)

// Darwin extends msghdr by a size_t.
type messageHeader struct {
	unix.Msghdr
	dataLen uint64
}

func (v *sendVector) setAddress(h *unix.Msghdr, addr *net.UDPAddr) {
	port := networkPort(addr.Port)
	if ip := addr.IP.To4(); ip != nil {
		v.v4 = unix.RawSockaddrInet4{Len: unix.SizeofSockaddrInet4, Family: unix.AF_INET, Port: port, Addr: [4]byte(ip)}
		h.Name, h.Namelen = &v.v4.Len, unix.SizeofSockaddrInet4
	} else {
		v.v6 = unix.RawSockaddrInet6{Len: unix.SizeofSockaddrInet6, Family: unix.AF_INET6, Port: port, Addr: [16]byte(addr.IP.To16())}
		h.Name, h.Namelen = &v.v6.Len, unix.SizeofSockaddrInet6
	}
}
