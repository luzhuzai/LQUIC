//go:build linux || freebsd

package udpio

import "net"

func (s *Socket) receive(buf []byte) (int, *net.UDPAddr, uint8, int, error) { return s.receiveMsg(buf) }
