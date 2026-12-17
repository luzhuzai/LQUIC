package transport

import (
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func bareConnectionForCloseTest() *Connection {
	return &Connection{
		state:    StateEstablished,
		recovery: recovery.New(1200, 25*time.Millisecond),
		closed:   make(chan struct{}),
		activity: make(chan struct{}, 1),
	}
}

func TestLocalCloseRemainsClosingForThreePTOs(t *testing.T) {
	c := bareConnectionForCloseTest()
	now := time.Now()
	c.initiateTransportCloseLocked(transportErrProtocolViolation, 0, "invalid frame")
	if c.state != StateClosing {
		t.Fatalf("state after local close = %v, want closing", c.state)
	}
	if len(c.pending) != 1 {
		t.Fatalf("pending close frames = %d, want 1", len(c.pending))
	}
	c.pending = nil // model the first close packet leaving the endpoint
	c.lastCloseSent = now
	c.closeDeadline = now.Add(3 * c.closePTO)
	c.OnTimer(now.Add(c.closePTO - time.Millisecond))
	if c.state != StateClosing {
		t.Fatalf("state before close deadline = %v, want closing", c.state)
	}
	c.pending = nil
	c.OnTimer(now.Add(c.closeDeadline.Sub(now)))
	if c.state != StateClosed {
		t.Fatalf("state at close deadline = %v, want closed", c.state)
	}
}

func TestClosingRetransmitsCloseAfterPTO(t *testing.T) {
	c := bareConnectionForCloseTest()
	c.initiateTransportCloseLocked(transportErrProtocolViolation, 0, "invalid frame")
	c.pending = nil
	c.lastCloseSent = time.Now()
	c.maybeResendCloseLocked(c.lastCloseSent.Add(c.closePTO - time.Millisecond))
	if len(c.pending) != 0 {
		t.Fatal("close retransmitted before PTO")
	}
	c.maybeResendCloseLocked(c.lastCloseSent.Add(c.closePTO))
	if len(c.pending) != 1 {
		t.Fatalf("pending close retransmissions = %d, want 1", len(c.pending))
	}
	if _, ok := c.pending[0].frame.(wire.ConnectionCloseFrame); !ok {
		t.Fatalf("queued frame is %T, want CONNECTION_CLOSE", c.pending[0].frame)
	}
}

func TestPeerCloseEntersSilentDraining(t *testing.T) {
	c := bareConnectionForCloseTest()
	now := time.Now()
	c.closePTO = time.Second
	c.pending = []queuedFrame{{level: tlsquic.LevelApplication, frame: wire.PingFrame{}}}
	c.enterDrainingLocked(now)
	deadline := c.closeDeadline
	if c.state != StateDraining {
		t.Fatalf("state after peer close = %v, want draining", c.state)
	}
	if len(c.pending) != 0 {
		t.Fatal("draining retained outbound frames")
	}
	if got := c.HandleDatagram([]byte{0}); got != nil {
		t.Fatalf("draining packet handling error = %v, want nil", got)
	}
	if err := c.OnTimer(deadline.Add(-time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if c.state != StateDraining {
		t.Fatalf("state before draining deadline = %v, want draining", c.state)
	}
	if err := c.OnTimer(deadline); err != nil {
		t.Fatal(err)
	}
	if c.state != StateClosed {
		t.Fatalf("state at draining deadline = %v, want closed", c.state)
	}
}

func TestPeerConnectionCloseFrameTransitionsToDraining(t *testing.T) {
	c := bareConnectionForCloseTest()
	if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.ConnectionCloseFrame{Application: true, ErrorCode: 7}); err != nil {
		t.Fatal(err)
	}
	if c.state != StateDraining {
		t.Fatalf("state after peer CONNECTION_CLOSE = %v, want draining", c.state)
	}
}
