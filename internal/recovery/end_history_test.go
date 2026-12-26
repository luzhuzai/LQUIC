package recovery

import (
	"testing"
	"time"
)

func TestEndStreamRecoveryDropsLateFeedback(t *testing.T) {
	c := New(1200, 0)
	c.SetHandshakeConfirmed()
	c.updateRTT(time.Millisecond, 0, false)
	for pn := range uint64(maxAuxiliary) {
		if err := c.OnPacketSent(Application, SentPacket{SentAt: epoch, Number: pn, Bytes: 48}); err != nil {
			t.Fatal(err)
		}
	}
	send(t, c, Application, maxAuxiliary, epoch, NotECT)
	d := &c.spaces[Application]
	if len(d.auxiliary) != maxAuxiliary || len(d.sent) != 1 {
		t.Fatal("missing active and late-feedback history")
	}
	rtt, cwnd, pto := c.RTT, c.Congestion, c.PTO(Application, -1)
	c.EndStreamRecovery()
	if d.auxiliary != nil || d.auxMax != 0 || d.sent != nil || d.storage != nil {
		t.Fatal("packet history survived teardown")
	}
	if c.RTT != rtt || c.Congestion != cwnd || c.PTO(Application, -1) != pto {
		t.Fatal("teardown changed final diagnostics")
	}
}
