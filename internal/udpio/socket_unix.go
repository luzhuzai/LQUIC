//go:build linux || darwin || freebsd

package udpio

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (s *Socket) configure() {
	raw, err := s.SyscallConn()
	if err != nil {
		return
	}
	s.raw = raw
	_ = raw.Control(func(fd uintptr) {
		// Dual-stack wildcard sockets can receive both traffic classes.
		v4 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_RECVTOS, 1) == nil
		v6 := unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_RECVTCLASS, 1) == nil
		s.ecn.Store(v4 || v6)
		s.configureOffload(int(fd))
	})
}

func (s *Socket) receiveMsg(buf []byte) (int, *net.UDPAddr, uint8, int, error) {
	var oob [128]byte
	n, used, flags, from, err := s.ReadMsgUDPAddrPort(buf, oob[:])
	// The returned address is immutable. Replace it on a cache miss so
	// queued datagrams keep their original peer through migration.
	addr := s.lastRemote
	if from.IsValid() && (addr == nil || addr.AddrPort() != from) {
		addr = net.UDPAddrFromAddrPort(from)
		s.lastRemote = addr
	}
	if err != nil {
		return 0, nil, 0, 0, err
	}
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return 0, addr, 0, 0, io.ErrShortBuffer
	}
	mark, seg := parseControl(oob[:used])
	return n, addr, mark, seg, nil
}

func parseControl(b []byte) (mark uint8, seg int) {
	for len(b) >= unix.CmsgLen(0) {
		hdr, data, rest, err := unix.ParseOneSocketControlMessage(b)
		if err != nil {
			break
		}
		b = rest
		switch {
		case hdr.Level == unix.IPPROTO_IP && (hdr.Type == unix.IP_TOS || hdr.Type == unix.IP_RECVTOS):
			if len(data) >= 4 {
				mark = uint8(binary.NativeEndian.Uint32(data)) & 3
			} else if len(data) > 0 {
				mark = data[0] & 3
			}
		case hdr.Level == unix.IPPROTO_IPV6 && hdr.Type == unix.IPV6_TCLASS:
			if len(data) >= 4 {
				mark = uint8(binary.NativeEndian.Uint32(data)) & 3
			}
		default:
			if size := groSize(hdr, data); size > 0 {
				seg = size
			}
		}
	}
	return mark, seg
}

// appendControl uses the platform's native cmsghdr size, length, and
// alignment. data includes the value only, without alignment padding.
func appendControl(b []byte, level, typ int32, data []byte) []byte {
	start := len(b)
	b = append(b, make([]byte, unix.CmsgSpace(len(data)))...)
	hdr := (*unix.Cmsghdr)(unsafe.Pointer(&b[start]))
	hdr.Level, hdr.Type = level, typ
	hdr.SetLen(unix.CmsgLen(len(data)))
	copy(b[start+unix.CmsgLen(0):], data)
	return b
}

func (s *Socket) appendSendControl(oob []byte, addr *net.UDPAddr, mark uint8, seg uint16) []byte {
	if mark != 0 {
		peer := addr
		if peer == nil {
			peer = s.remote
		}
		var value [4]byte
		binary.NativeEndian.PutUint32(value[:], uint32(mark))
		if peer != nil && peer.IP.To4() != nil {
			oob = appendControl(oob, unix.IPPROTO_IP, unix.IP_TOS, value[:])
		} else {
			oob = appendControl(oob, unix.IPPROTO_IPV6, unix.IPV6_TCLASS, value[:])
		}
	}
	if seg != 0 {
		oob = appendGSO(oob, seg)
	}
	return oob
}

func (s *Socket) writeMsg(payload []byte, addr *net.UDPAddr, mark uint8, seg uint16, try bool) (int, error) {
	if try && s.CanTryWrite(addr) {
		return s.trySend(payload, addr, mark, seg)
	}
	var control [64]byte
	oob := s.appendSendControl(control[:0], addr, mark, seg)
	n, _, err := s.WriteMsgUDP(payload, oob, addr)
	return n, err
}

// Use Control and MSG_DONTWAIT so even another writer sleeping in the
// Go poller on a shared socket cannot block this worker. Keep the callback
// and sockaddr storage in the pool, clearing caller buffers after the call.
type sendAttempt struct {
	v4        unix.SockaddrInet4
	v6        unix.SockaddrInet6
	addr      unix.Sockaddr
	control   [64]byte
	data, oob []byte
	send      func(uintptr)
	n         int
	err       error
}

var attempts = sync.Pool{New: func() any {
	a := new(sendAttempt)
	a.send = func(fd uintptr) {
		if a.trySingle(fd) {
			return
		}
		for {
			a.n, a.err = unix.SendmsgN(int(fd), a.data, a.oob, a.addr, unix.MSG_DONTWAIT)
			if a.err != unix.EINTR {
				return
			}
		}
	}
	return a
}}

func (s *Socket) trySend(data []byte, addr *net.UDPAddr, mark uint8, seg uint16) (int, error) {
	a := attempts.Get().(*sendAttempt)
	if addr != nil {
		if ip := addr.IP.To4(); ip != nil && s.LocalAddr().(*net.UDPAddr).IP.To4() != nil {
			a.v4.Port, a.v4.Addr = addr.Port, [4]byte(ip)
			a.addr = &a.v4
		} else {
			a.v6.Port, a.v6.Addr = addr.Port, [16]byte(addr.IP.To16())
			a.addr = &a.v6
		}
	}
	a.data, a.oob = data, s.appendSendControl(a.control[:0], addr, mark, seg)
	err := s.raw.Control(a.send)
	n, sendErr := a.n, a.err
	a.data, a.oob, a.addr, a.err = nil, nil, nil, nil
	attempts.Put(a)
	if err != nil {
		return 0, err
	}
	return n, sendErr
}

// A failed MTU probe says nothing about socket capabilities. Keep
// EMSGSIZE visible to path discovery, including on marked datagrams.
func unsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EIO)
}

func (s *Socket) bufferSizes() (r, w int, err error) {
	raw, err := s.SyscallConn()
	if err != nil {
		return
	}
	if e := raw.Control(func(fd uintptr) {
		r, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF)
		if err == nil {
			w, err = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
		}
	}); e != nil {
		err = e
	}
	return
}
