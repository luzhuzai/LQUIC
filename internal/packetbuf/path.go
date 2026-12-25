package packetbuf

// PathSize covers datagrams on common Ethernet paths. Idle storage can
// serve another stage of the pipeline only after exclusive ownership ends.
const PathSize = 1536

var path = newBlockCache[[PathSize]byte]((2 << 20) / PathSize / transfer * transfer)

// GetPath transfers exclusive ownership of a clean path-sized block.
func GetPath() *[PathSize]byte {
	b := path.get()
	clear(b[:])
	return b
}

// CopyPath takes a payload of at most PathSize bytes. Initialize the
// occupied prefix once and erase only the unfilled tail. A previous owner
// might have held plaintext even if this owner will send a UDP packet.
func CopyPath(src []byte) []byte {
	b := path.get()
	n := len(src)
	copy(b[:n], src)
	clear(b[n:])
	return b[:n]
}

// PutPath returns a whole block once no slices reference its contents.
func PutPath(b *[PathSize]byte) { path.put(b) }

// ReceiveTarget borrows uninitialized storage exclusively for a receive
// iovec. The kernel must fill the prefix and the reader must clear the
// remaining capacity before handing the block to a packet consumer.
func ReceiveTarget() *[PathSize]byte {
	return path.get()
}
