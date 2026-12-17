//go:build darwin || freebsd

package udpio

import "golang.org/x/sys/unix"

func (*Socket) configureOffload(int)        {}
func appendGSO(oob []byte, _ uint16) []byte { return oob }
func groSize(unix.Cmsghdr, []byte) int      { return 0 }
