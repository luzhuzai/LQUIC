//go:build !linux && !darwin && !freebsd

package udpio

import (
	"errors"
	"net"
)

func (*Socket) configure() {}
func (s *Socket) receive(buf []byte) (int, *net.UDPAddr, uint8, int, error) {
	n, addr, err := s.UDPConn.ReadFromUDP(buf)
	return n, addr, 0, 0, err
}
func (*Socket) writeMsg([]byte, *net.UDPAddr, uint8, uint16) (int, error) { return 0, net.ErrClosed }
func unsupported(error) bool                                              { return false }

func (*Socket) bufferSizes() (int, int, error) { return 0, 0, errors.ErrUnsupported }
