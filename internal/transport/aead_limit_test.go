package transport

import (
	"errors"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestSealLimitSharedAcrossPaths(t *testing.T) {
	const level = tlsquic.LevelApplication
	c := bareConnectionForCloseTest()
	c.cfg.MaxDatagramSize = 1200
	c.handshakeConfirmed = true
	before := testKey(t, 3)
	c.keysWrite[level] = before
	c.keyUpdate.setWrite(before)
	if err := c.keyUpdate.setRead(testKey(t, 5)); err != nil {
		t.Fatal(err)
	}
	c.sealed[level] = aesPacketLimit - updateMargin
	c.keyUpdate.notePathWrite(1, 9)
	ranges := []wire.AckRange{{Smallest: 9, Largest: 9}}
	c.keyUpdate.notePathAck(2, ranges, time.Now())
	if c.keyUpdate.writePhaseAcked {
		t.Fatal("ACK on wrong path confirmed key phase")
	}
	c.keyUpdate.notePathAck(1, ranges, time.Now())
	send := func() error { return c.sendPacketLocked(level, []wire.Frame{wire.PingFrame{}}, false, Path{}, false) }
	c.cfg.Role = Server
	if err := send(); !errors.Is(err, errAmplificationBlocked) || c.sealed[level] != aesPacketLimit-updateMargin || c.keyUpdate.phase {
		t.Fatalf("blocked packet consumed key use: %v", err)
	}
	c.addressValidated = true
	if err := send(); err != nil {
		t.Fatal(err)
	}
	if c.keysWrite[level] == before || !c.keyUpdate.phase || c.sealed[level] != 1 || len(c.out) != 1 {
		t.Fatal("missing key rotation before packet encryption")
	}
	data := c.out[0].Data
	n, pn, err := c.keysWrite[level].UnprotectHeader(data, 1, false)
	if err != nil || data[0]&4 == 0 {
		t.Fatalf("wrong key phase on wire: %v", err)
	}
	if _, err = c.keysWrite[level].Open(pn, data[:1+n], data[1+n:]); err != nil {
		t.Fatal(err)
	}
	// No ACK for the new phase, so we cannot update again.
	c.sealed[level] = aesPacketLimit
	if err := send(); !errors.Is(err, ErrAEADLimit) || c.State() != StateClosed || len(c.out) != 0 {
		t.Fatalf("failed to stop after hard limit: %v", err)
	}
}

func TestAuthenticationFailureLimit(t *testing.T) {
	for _, suite := range []packetprotection.Suite{packetprotection.TLSAES128GCM_SHA256, packetprotection.TLSChaCha20Poly1305SHA256} {
		c := bareConnectionForCloseTest()
		keys, err := packetprotection.KeysFromTrafficSecret(make([]byte, 32), suite)
		if err != nil {
			t.Fatal(err)
		}
		if err = c.keyUpdate.setRead(keys); err != nil {
			t.Fatal(err)
		}
		limit := uint64(1 << 52)
		if suite == packetprotection.TLSChaCha20Poly1305SHA256 {
			limit = 1 << 36
		}
		c.failedAuth = limit - 2
		for _, n := range []int{19, 32} {
			_, _, err := c.openApplicationPacketLocked(make([]byte, n), 1)
			if !errors.Is(err, ErrDiscardPacket) {
				t.Fatalf("short or corrupt packet: %v", err)
			}
		}
		if c.failedAuth != limit-1 {
			t.Fatalf("bad packet counted per trial instead of once: %d", c.failedAuth)
		}
		_, _, err = c.openApplicationPacketLocked(make([]byte, 32), 1)
		if !errors.Is(err, ErrAEADLimit) || errorCode(err) != 0xf || c.State() != StateClosed || c.Err() != err {
			t.Fatalf("integrity limit: %v", err)
		}
	}
}
