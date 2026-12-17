//go:build !darwin && !linux

package udpio

import "net"

type receiver struct{}

func (*Socket) setupReceiver() {}

func (*Socket) readVectorDatagram() ([]byte, *net.UDPAddr, uint8, bool, error) {
	return nil, nil, 0, false, nil
}
