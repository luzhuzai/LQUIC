package server

import (
	"net"
	"testing"
)

func TestSameUDPAddr(t *testing.T) {
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 4433}
	if !sameUDPAddr(a, &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 4433}) {
		t.Fatal("equal UDP addresses did not match")
	}
	for _, b := range []*net.UDPAddr{
		{IP: net.ParseIP("192.0.2.2"), Port: 4433},
		{IP: net.ParseIP("192.0.2.1"), Port: 4434},
	} {
		if sameUDPAddr(a, b) {
			t.Fatalf("different UDP address matched: %v", b)
		}
	}
	if !sameUDPAddr(nil, nil) || sameUDPAddr(a, nil) {
		t.Fatal("nil address comparison is incorrect")
	}
}

func TestHandleDatagramKeepsOriginalPath(t *testing.T) {
	cid := []byte("12345678")
	original := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 4433}
	server := &Server{
		active: map[string]peerConn{
			string(cid): {addr: cloneUDPAddr(original)},
		},
	}
	// A short-header packet addressed to an active CID arrives from another
	// tuple. It must be ignored until QUIC path validation is implemented.
	datagram := append([]byte{0x40}, cid...)
	datagram = append(datagram, 0x00)
	server.handleDatagram(datagram, &net.UDPAddr{IP: net.ParseIP("198.51.100.9"), Port: 5555})
	if !sameUDPAddr(server.active[string(cid)].addr, original) {
		t.Fatal("server changed the peer address before path validation")
	}
}
