package server

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestVersionNegotiationResponse(t *testing.T) {
	clientDCID := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	clientSCID := []byte{9, 8, 7, 6, 5, 4, 3, 2}
	initial := []byte{0xc0}
	var version [4]byte
	binary.BigEndian.PutUint32(version[:], 0xfaceb00c)
	initial = append(initial, version[:]...)
	initial = append(initial, byte(len(clientDCID)))
	initial = append(initial, clientDCID...)
	initial = append(initial, byte(len(clientSCID)))
	initial = append(initial, clientSCID...)
	initial = append(initial, make([]byte, 1200-len(initial))...)
	response, ok := versionNegotiationResponse(initial)
	if !ok {
		t.Fatal("expected Version Negotiation response")
	}
	h, _, err := wire.ParseHeader(response, 0)
	if err != nil {
		t.Fatal(err)
	}
	if h.Type != wire.PacketVersionNegotiation || !bytes.Equal(h.DestConnID, clientSCID) || !bytes.Equal(h.SrcConnID, clientDCID) {
		t.Fatalf("unexpected response header: %#v", h)
	}
	if len(h.VersionList) != 2 || h.VersionList[0] != wire.Version1 || h.VersionList[1] != wire.Version2 {
		t.Fatalf("unexpected versions: %v", h.VersionList)
	}
	if _, ok := versionNegotiationResponse(initial[:1199]); ok {
		t.Fatal("responded to undersized unsupported-version datagram")
	}
}
