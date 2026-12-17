package udpio

import "golang.org/x/sys/unix"

const receiveMany = unix.SYS_RECVMMSG

// Linux mmsghdr adds a 32-bit message length after msghdr. Go inserts
// the same trailing alignment padding on 64-bit systems as the kernel ABI.
type messageHeader struct {
	unix.Msghdr
	dataLen uint32
}
