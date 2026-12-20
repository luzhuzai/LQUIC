// Package protocol holds shared QUIC values independent of packet encoding.
package protocol

// PacketRange is an inclusive interval of packet numbers in one number space.
type PacketRange struct {
	Smallest uint64
	Largest  uint64
}
