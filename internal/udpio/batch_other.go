//go:build !darwin && !linux

package udpio

import "net"

func (*Socket) writeVector([][]byte, *net.UDPAddr, uint8, bool) (int, error) { return 0, nil }
