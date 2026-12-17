package server

import (
	"net"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestRetryTokenRoundTripAndAddressBinding(t *testing.T) {
	manager, err := newRetryTokenManager()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	manager.now = func() time.Time { return now }
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4433}
	want := retryTokenClaims{Version: wire.Version2, OriginalDestinationCID: []byte{1, 2, 3}, RetrySourceCID: []byte{4, 5, 6}, ClientSourceCID: []byte{7, 8, 9}}
	token, err := manager.issue(addr, want)
	if err != nil {
		t.Fatal(err)
	}
	got, err := manager.validate(addr, token)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != want.Version || !equalCID(got.OriginalDestinationCID, want.OriginalDestinationCID) || !equalCID(got.RetrySourceCID, want.RetrySourceCID) || !equalCID(got.ClientSourceCID, want.ClientSourceCID) {
		t.Fatalf("got claims %#v, want %#v", got, want)
	}
	if _, err := manager.validate(&net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 4433}, token); err == nil {
		t.Fatal("accepted token from a different client address")
	}
	tampered := append([]byte(nil), token...)
	tampered[len(tampered)-1] ^= 1
	if _, err := manager.validate(addr, tampered); err == nil {
		t.Fatal("accepted tampered token")
	}
}

func TestRetryTokenExpiryAndMalformedInputs(t *testing.T) {
	manager, err := newRetryTokenManager()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	manager.now = func() time.Time { return now }
	addr := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4433}
	token, err := manager.issue(addr, retryTokenClaims{Version: wire.Version1, OriginalDestinationCID: []byte{1}, RetrySourceCID: []byte{2}, ClientSourceCID: []byte{3}})
	if err != nil {
		t.Fatal(err)
	}
	manager.now = func() time.Time { return now.Add(retryTokenLifetime + time.Second) }
	if _, err := manager.validate(addr, token); err == nil {
		t.Fatal("accepted expired token")
	}
	if _, err := manager.validate(addr, token[:len(token)-1]); err == nil {
		t.Fatal("accepted truncated token")
	}
	if _, err := manager.issue(addr, retryTokenClaims{Version: wire.Version1, OriginalDestinationCID: []byte{1}, RetrySourceCID: []byte{1}}); err == nil {
		t.Fatal("accepted Retry source CID equal to original destination CID")
	}
}
