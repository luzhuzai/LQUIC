package wire

import "github.com/luzhuzai/LQUIC/internal/protocol"

// Version is the 32-bit QUIC version on the wire.
type Version uint32

const (
	VersionNegotiation Version = 0
	Version1           Version = 0x00000001
	Version2           Version = 0x6b3343cf
)

const MaxConnectionIDLen = 20

type HeaderForm uint8

const (
	ShortHeader HeaderForm = iota
	LongHeader
)

// PacketType is interpreted according to the packet's QUIC version.
type PacketType uint8

const (
	PacketInitial PacketType = iota
	PacketZeroRTT
	PacketHandshake
	PacketRetry
	PacketOneRTT
	PacketVersionNegotiation
)

// Header contains invariant header fields. For protected packets, PacketNumber
// and PacketNumberLen are only meaningful after header protection is removed.
// PacketLen is the packet boundary in the containing datagram when known.
type Header struct {
	Form              HeaderForm
	Type              PacketType
	FirstByte         byte
	Version           Version
	DestConnID        []byte
	SrcConnID         []byte
	Token             []byte
	Length            uint64
	PacketNumber      uint64
	PacketNumberLen   int
	VersionList       []Version
	RetryIntegrityTag [16]byte
	PacketLen         int
}

// AckRange is inclusive at both ends.
type AckRange = protocol.PacketRange

// ECNCounts carries the three ACK_ECN counters.
type ECNCounts struct{ ECT0, ECT1, CE uint64 }
