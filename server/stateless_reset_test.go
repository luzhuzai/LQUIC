package server

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestStatelessResetPacket(t *testing.T) {
	key := [32]byte{1, 2, 3}
	newEndpoint := func() *Server {
		s, err := New(Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{}, StatelessResetKey: &key})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := newEndpoint()
	h := wire.Header{Form: wire.ShortHeader, FirstByte: 0x40, DestConnID: []byte("01234567")}
	token := s.resetToken(h.DestConnID)
	restarted := newEndpoint()
	for _, size := range []int{21, 28, 29, 43, 1200} {
		packet := restarted.statelessReset(make([]byte, size), h)
		if size < 29 {
			if packet != nil {
				t.Fatalf("answered undersized packet %d", size)
			}
			continue
		}
		if len(packet) < 21 || len(packet) >= size || packet[0]&0xc0 != 0x40 || !bytes.Equal(packet[len(packet)-16:], token[:]) {
			t.Fatalf("invalid reset for %d-byte packet: %x", size, packet)
		}
	}
	if s.resetToken([]byte("12345678")) == token {
		t.Fatal("distinct CIDs produced identical tokens")
	}
}

func TestNewTokenScopeAndExpiry(t *testing.T) {
	manager, err := newRetryTokenManager()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	manager.now = func() time.Time { return now }
	a := &net.UDPAddr{IP: net.ParseIP("192.0.2.1"), Port: 4443}
	token, err := manager.issueAddressToken(a, wire.Version1)
	if err != nil {
		t.Fatal(err)
	}
	other, err := manager.issueAddressToken(a, wire.Version1)
	if err != nil || bytes.Equal(token, other) {
		t.Fatal("address tokens are not unique")
	}
	a.Port++
	if !manager.validAddressToken(a, wire.Version1, token) {
		t.Fatal("port change invalidated address token")
	}
	if manager.validAddressToken(a, wire.Version2, token) {
		t.Fatal("accepted wrong-version token")
	}
	a.IP = net.ParseIP("192.0.2.2")
	if manager.validAddressToken(a, wire.Version1, token) {
		t.Fatal("accepted wrong-IP token")
	}
	a.IP = net.ParseIP("192.0.2.1")
	other[len(other)-1] ^= 1
	if manager.validAddressToken(a, wire.Version1, other) {
		t.Fatal("accepted modified token")
	}
	now = now.Add(addressTokenLifetime + time.Second)
	if manager.validAddressToken(a, wire.Version1, token) {
		t.Fatal("accepted expired token")
	}
}

func TestInvalidRetryReturnsProtectedClose(t *testing.T) {
	for _, version := range []wire.Version{wire.Version1, wire.Version2} {
		h := wire.Header{Form: wire.LongHeader, Type: wire.PacketInitial, Version: version, DestConnID: []byte("serverid"), SrcConnID: []byte("clientid"), Token: bytes.Clone(retryTokenMagic), PacketNumberLen: 1, Length: 1 + 16 + 1100}
		clientKeys, serverKeys, err := packetprotection.InitialSecretsForVersion(h.DestConnID, packetprotection.Version(version))
		if err != nil {
			t.Fatal(err)
		}
		header, err := wire.EncodeHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		offset := len(header)
		header = append(header, 5)
		payload := make([]byte, 1100)
		payload[0] = 1
		cipher, err := clientKeys.Seal(5, header, payload)
		if err != nil {
			t.Fatal(err)
		}
		data := append(header, cipher...)
		if err := clientKeys.ProtectHeader(data, offset, true); err != nil {
			t.Fatal(err)
		}
		h.PacketLen = len(data)
		reply := invalidTokenResponse(data, h, offset, []byte("server02"))
		resp, pnOff, err := wire.ParseHeader(reply, 0)
		if err != nil || resp.Type != wire.PacketInitial || !bytes.Equal(resp.DestConnID, h.SrcConnID) {
			t.Fatalf("invalid response %v: %v", resp, err)
		}
		pnLen, pn, err := serverKeys.UnprotectHeader(reply, pnOff, true)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := serverKeys.Open(pn, reply[:pnOff+pnLen], reply[pnOff+pnLen:])
		if err != nil {
			t.Fatal(err)
		}
		frames, err := wire.ParseFrames(plain)
		if err != nil || len(frames) != 1 || frames[0].(wire.ConnectionCloseFrame).ErrorCode != 0x0b {
			t.Fatalf("unexpected reply %v, %v", frames, err)
		}
		data[len(data)-1] ^= 1
		if invalidTokenResponse(data, h, offset, []byte("server02")) != nil {
			t.Fatal("responded to unauthenticated packet")
		}
	}
}
