//go:build !linux

package udpio

func (*Socket) expandReceiveQueue(int) bool { return false }
