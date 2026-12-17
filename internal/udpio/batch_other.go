//go:build !darwin

package udpio

import "net"

func (*Socket) writeVector([][]byte, *net.UDPAddr, uint8) (int, error) { return 0, nil }

type receiver struct{}

func (*Socket) setupReceiver() {}

func (*Socket) readVectorDatagram() ([]byte, *net.UDPAddr, uint8, bool, error) {
	return nil, nil, 0, false, nil
}
