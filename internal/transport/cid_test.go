package transport

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func peerCID(seq, floor uint64) wire.NewConnectionIDFrame {
	return wire.NewConnectionIDFrame{
		Sequence: seq, RetirePriorTo: floor,
		ConnectionID:        []byte{0xec, byte(seq)},
		StatelessResetToken: bytes.Repeat([]byte{byte(seq)}, 16),
	}
}

func TestConnectionIDSequenceAndRetirement(t *testing.T) {
	s := newCIDState([]byte("local"), []byte("peer"), 2, 2)
	if seq, err := s.addLocal([]byte("spare"), make([]byte, 16)); err != nil || seq != 1 {
		t.Fatalf("new CID at sequence %d, err %v", seq, err)
	}
	if !s.acceptsLocal([]byte("local")) || !s.acceptsLocal([]byte("spare")) {
		t.Fatal("issuing a spare lost the original or spare CID")
	}
	if _, _, err := s.retireLocal(2); err == nil {
		t.Fatal("accepted retirement of an unissued sequence")
	}
	if _, ok, err := s.retireLocal(0); err != nil || !ok || s.acceptsLocal([]byte("local")) {
		t.Fatalf("retire initial CID = %t, %v", ok, err)
	}
	if _, ok, err := s.retireLocal(0); err != nil || ok {
		t.Fatal("duplicate retirement was not idempotent")
	}
	if !bytes.Equal(s.currentLocalCID(), []byte("spare")) {
		t.Fatal("failed to promote remaining local CID")
	}
	if seq, err := s.addLocal([]byte("newer"), bytes.Repeat([]byte{1}, 16)); err != nil || seq != 2 {
		t.Fatalf("replacement sequence = %d, err %v", seq, err)
	}
}

func TestNewConnectionIDLimitAndReordering(t *testing.T) {
	s := newCIDState([]byte("local"), []byte("peer"), 2, 2)
	for range 2 {
		cid, retire, err := s.receiveNewPeer(peerCID(1, 0))
		if err != nil || len(retire) != 0 || !bytes.Equal(cid, []byte("peer")) {
			t.Fatalf("spare triggered unnecessary rotation: %x, %v, %v", cid, retire, err)
		}
	}
	if _, _, err := s.receiveNewPeer(peerCID(3, 0)); !errors.Is(err, errConnectionIDLimit) || errorCode(err) != 0x09 || len(s.peer) != 2 {
		t.Fatalf("non-atomic limit check: err=%v, peer count %d", err, len(s.peer))
	}
	cid, retire, err := s.receiveNewPeer(peerCID(3, 3))
	slices.Sort(retire)
	if err != nil || !bytes.Equal(cid, peerCID(3, 3).ConnectionID) || !slices.Equal(retire, []uint64{0, 1}) {
		t.Fatalf("replace all: cid %x, retire %v, err %v", cid, retire, err)
	}
	_, retire, err = s.receiveNewPeer(peerCID(2, 1))
	if err != nil || !slices.Equal(retire, []uint64{2}) || s.peerCurrent != 3 || s.activePeerCount() != 1 {
		t.Fatalf("out-of-order CID: retire %v, current %d, err %v", retire, s.peerCurrent, err)
	}
	_, retire, err = s.receiveNewPeer(peerCID(2, 1))
	if err != nil || len(retire) != 0 {
		t.Fatal("duplicate out-of-order CID not ignored")
	}
}

func TestNewConnectionIDConflictsAndZeroLength(t *testing.T) {
	s := newCIDState([]byte("local"), []byte("peer"), 4, 4)
	if _, _, err := s.receiveNewPeer(peerCID(1, 0)); err != nil {
		t.Fatal(err)
	}
	for _, f := range []wire.NewConnectionIDFrame{
		{Sequence: 1, ConnectionID: []byte("changed"), StatelessResetToken: peerCID(1, 0).StatelessResetToken},
		{Sequence: 2, ConnectionID: []byte("peer"), StatelessResetToken: peerCID(2, 0).StatelessResetToken},
		{Sequence: 2, ConnectionID: []byte("other"), StatelessResetToken: peerCID(1, 0).StatelessResetToken},
		peerCID(2, 3),
	} {
		if _, _, err := s.receiveNewPeer(f); err == nil {
			t.Fatalf("accepted conflicting frame %#v", f)
		}
	}
	s = newCIDState(nil, nil, 2, 2)
	if _, _, err := s.receiveNewPeer(peerCID(1, 0)); err == nil {
		t.Fatal("accepted NEW_CONNECTION_ID with zero-length CID")
	}
	if _, _, err := s.retireLocal(0); err == nil {
		t.Fatal("accepted RETIRE_CONNECTION_ID with zero-length CID")
	}
}

func TestStatelessResetEligibilityAndDraining(t *testing.T) {
	c := bareConnectionForCloseTest()
	c.started = true
	c.cids = newCIDState([]byte("local"), []byte("peer"), 2, 2)
	firstToken := bytes.Repeat([]byte{42}, 16)
	err := c.cids.setPeerParameters(TransportParameters{HasStatelessResetToken: true, StatelessResetToken: firstToken})
	if err != nil {
		t.Fatal(err)
	}
	first := append(make([]byte, 5), firstToken...)
	c.cids.noteSent([]byte("peer"), nil)
	if c.HandleStatelessReset(first[1:]) {
		t.Fatal("accepted an undersized reset")
	}
	frame := peerCID(1, 0)
	if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, frame); err != nil {
		t.Fatal(err)
	}
	second := append([]byte{0xc0, 1, 2, 3, 4}, frame.StatelessResetToken...)
	if c.HandleStatelessReset(second) {
		t.Fatal("accepted never-used token")
	}
	if err := c.rotateConnectionIDLocked(); err != nil {
		t.Fatal(err)
	}
	if c.HandleStatelessReset(first) {
		t.Fatal("accepted retired token")
	}
	c.cids.noteSent(c.cfg.PeerConnID, nil)
	c.out = []OutboundDatagram{{Data: []byte{1}}}
	if err := c.HandleDatagram(second); err != nil {
		t.Fatal(err)
	}
	if c.State() != StateDraining || !errors.Is(c.Err(), ErrStatelessReset) || len(c.pending) != 0 || len(c.DrainDatagrams()) != 0 {
		t.Fatalf("state %v, error %v", c.State(), c.Err())
	}
}

func TestCIDRetirementRetention(t *testing.T) {
	s := newCIDState([]byte("local"), []byte("peer"), 2, 2)
	for seq := uint64(1); seq < 200; seq++ {
		_, retired, err := s.receiveNewPeer(peerCID(seq, seq))
		if err != nil || !slices.Equal(retired, []uint64{seq - 1}) {
			t.Fatalf("seq %d, retired %v, err %v", seq, retired, err)
		}
		s.ackRetirement(seq - 1)
	}
	if len(s.peer) > 33 || len(s.peerTokens) > 33 || len(s.peerByCID) > 33 {
		t.Fatal("ACKed CID history grew without bound")
	}
	if _, _, err := s.receiveNewPeer(peerCID(1, 1)); err != nil || s.activePeerCount() != 1 {
		t.Fatalf("old sequence was resurrected: %v", err)
	}
}
