package transport

import (
	"errors"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func testKey(t *testing.T, fill byte) *packetprotection.Keys {
	t.Helper()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = fill + byte(i)
	}
	keys, err := packetprotection.KeysFromTrafficSecret(secret, packetprotection.TLSAES128GCM_SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func TestKeyUpdateInitiationRequiresConfirmationAndCurrentPhaseACK(t *testing.T) {
	var state keyUpdateState
	if err := state.setRead(testKey(t, 1)); err != nil {
		t.Fatal(err)
	}
	state.setWrite(testKey(t, 80))
	state.noteWritePacket(5)
	if err := state.canInitiate(false, time.Now(), time.Second); err == nil {
		t.Fatal("key update allowed before handshake confirmation")
	}
	state.noteAck([]wire.AckRange{{Smallest: 6, Largest: 8}}, time.Now())
	if err := state.canInitiate(true, time.Now(), time.Second); err == nil {
		t.Fatal("key update allowed without ACK of current-phase packet")
	}
	state.noteAck([]wire.AckRange{{Smallest: 5, Largest: 7}}, time.Now())
	if err := state.canInitiate(true, time.Now(), time.Second); err != nil {
		t.Fatalf("acknowledged current phase should allow update: %v", err)
	}
}

func TestKeyUpdateInitiatorRetainsPreviousReadKeysAndExpiresThem(t *testing.T) {
	var state keyUpdateState
	oldRead, oldWrite := testKey(t, 2), testKey(t, 90)
	if err := state.setRead(oldRead); err != nil {
		t.Fatal(err)
	}
	state.setWrite(oldWrite)
	state.noteWritePacket(3)
	state.noteAck([]wire.AckRange{{Smallest: 3, Largest: 3}}, time.Now())
	now, pto := time.Now(), 100*time.Millisecond
	if err := state.initiate(now); err != nil {
		t.Fatal(err)
	}
	if !state.phase {
		t.Fatal("key phase did not toggle")
	}
	if state.readPrevious != oldRead || state.writeCurrent == oldWrite {
		t.Fatal("key generations were not advanced correctly")
	}
	if state.hasPreviousMaxPN {
		t.Fatal("previous read-key boundary was set before new-phase packet arrival")
	}
	if state.readCurrent == oldRead || state.readNext == nil {
		t.Fatal("current and next read generations are not installed")
	}
	state.expirePrevious(now.Add(time.Hour))
	if state.readPrevious == nil {
		t.Fatal("old keys were discarded before a new-phase packet was received")
	}
	state.noteReceivedCurrent(8, now, pto)
	if !state.hasPreviousMaxPN || state.readPreviousMaxPN != 7 {
		t.Fatal("previous read-key packet-number boundary was not retained")
	}
	state.expirePrevious(now.Add(3 * pto))
	if state.readPrevious != nil {
		t.Fatal("previous read keys were not expired after three PTOs")
	}
}

func TestKeyUpdateResponderRejectsSecondUpdateUntilACKSent(t *testing.T) {
	var state keyUpdateState
	if err := state.setRead(testKey(t, 3)); err != nil {
		t.Fatal(err)
	}
	state.setWrite(testKey(t, 100))
	now := time.Now()
	if err := state.acceptPeerUpdate(10, now, 100*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if !state.hasPreviousMaxPN || state.readPreviousMaxPN != 9 {
		t.Fatal("peer update did not establish the prior-phase packet number boundary")
	}
	if !state.phase || !state.responsePending {
		t.Fatal("peer update did not advance state and require an ACK")
	}
	if err := state.acceptPeerUpdate(12, now, 100*time.Millisecond); !errors.Is(err, ErrKeyUpdateError) {
		t.Fatalf("second unacknowledged update error = %v", err)
	}
	state.noteAckPacketSent([]wire.AckRange{{Smallest: 9, Largest: 9}})
	if !state.responsePending {
		t.Fatal("unrelated ACK cleared response pending")
	}
	state.noteAckPacketSent([]wire.AckRange{{Smallest: 10, Largest: 10}})
	if state.responsePending {
		t.Fatal("ACK carrying the triggering packet did not clear response pending")
	}
}
