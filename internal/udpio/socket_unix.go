//go:build linux || darwin || freebsd

package udpio

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"unsafe"

	"golang.org/x/sys/unix"
)

func (s *Socket) configure() {
	raw, err := s.SyscallConn()
	if err != nil {
		return
	}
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

func (s *Socket) writeMsg(payload []byte, addr *net.UDPAddr, mark uint8, seg uint16) (int, error) {
	var control [64]byte
	oob := control[:0]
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
	n, _, err := s.WriteMsgUDP(payload, oob, addr)
	return n, err
}

func unsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOPROTOOPT) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EIO) || errors.Is(err, unix.EMSGSIZE)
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
