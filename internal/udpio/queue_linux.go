package udpio

import "golang.org/x/sys/unix"

// Linux can report success while silently clamping SO_RCVBUF below the
// default. A process with permission can request the full queue on this
// socket only. Keep the ordinary buffer if the kernel denies the request.
func (s *Socket) expandReceiveQueue(size int) bool {
	if s.raw == nil {
		return false
	}
	expanded := false
	err := s.raw.Control(func(fd uintptr) {
		expanded = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size) == nil
	})
	return err == nil && expanded
}
