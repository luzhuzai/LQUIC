//go:build linux

package udpio

import (
	"encoding/binary"
	"golang.org/x/sys/unix"
)

func (s *Socket) configureOffload(fd int) {
	_, err := unix.GetsockoptInt(fd, unix.SOL_UDP, unix.UDP_SEGMENT)
	s.gso.Store(err == nil)
	s.gro = unix.SetsockoptInt(fd, unix.SOL_UDP, unix.UDP_GRO, 1) == nil
}

func appendGSO(oob []byte, seg uint16) []byte {
	var buf [2]byte
	binary.NativeEndian.PutUint16(buf[:], seg)
	return appendControl(oob, unix.SOL_UDP, unix.UDP_SEGMENT, buf[:])
}

func groSize(hdr unix.Cmsghdr, data []byte) int {
	if hdr.Level == unix.SOL_UDP && hdr.Type == unix.UDP_GRO && len(data) >= 4 {
		return int(binary.NativeEndian.Uint32(data))
	}
	return 0
}
