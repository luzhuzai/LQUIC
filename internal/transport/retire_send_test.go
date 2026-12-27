package transport

import (
	"bytes"
	"crypto/tls"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestTerminalStreamFlight(t *testing.T) {
	for _, mode := range []string{"direct", "closing", "draining", "expired"} {
		t.Run(mode, func(t *testing.T) {
			st, _ := queuedStream(t, 1<<20)
			c := st.conn
			c.handshakeConfirmed = true
			c.recovery.SetHandshakeConfirmed()
			snapshot := bytes.Repeat([]byte{0xab}, 4096)
			submit := func(p []byte) {
				t.Helper()
				if n, err := WriteStatic(st, p); err != nil || n != len(p) {
					t.Fatalf("static write %d, %v", n, err)
				}
			}
			submit(snapshot[:1024])
			if err := c.flushLocked(); err != nil {
				t.Fatal(err)
			}
			flight, ok := c.recovery.ProbePacket(recovery.Application)
			if !ok || &mustStream(flight.Frames.Values()[0]).Data[0] != &snapshot[0] {
				t.Fatal("no outstanding snapshot")
			}
			submit(snapshot[1024:2048])
			c.drainWritesLocked()
			submit(snapshot[2048:])
			if len(c.pending) == 0 {
				t.Fatal("no pending data")
			}
			before := c.Stats()
			pto := c.currentPTO()
			switch mode {
			case "direct":
				var err error
				c.tls, _, err = tlsquic.NewClient(&tls.Config{}, []byte("12345678"))
				if err != nil {
					t.Fatal(err)
				}
				c.Close(nil)
			case "closing":
				if err := c.CloseWithError(4, "done"); err != nil {
					t.Fatal(err)
				}
				if c.closeFrame == nil || c.closePTO != pto || c.lastCloseSent.IsZero() {
					t.Fatal("lost closing state")
				}
			case "expired":
				c.expireLocked(nil)
			case "draining":
				c.enterDrainingLocked(time.Now())
			}
			if _, ok := c.recovery.ProbePacket(recovery.Application); ok || len(c.pending) != 0 {
				t.Fatal("shutdown retained a stream transmission")
			}
			if after := c.Stats(); after.BytesInFlight != before.BytesInFlight || after.CongestionWindow != before.CongestionWindow || after.LostPackets != before.LostPackets {
				t.Fatal("shutdown changed delivery statistics")
			}
			// A detached recovery record may still have another reader.
			if !bytes.Equal(mustStream(flight.Frames.Values()[0]).Data, snapshot[:1024]) {
				t.Fatal("modified borrowed data")
			}
		})
	}
}

func TestTerminalReplayCopies(t *testing.T) {
	c := resetConnection()
	c.closed = make(chan struct{})
	extra := recovery.New(1200, time.Millisecond*25)
	c.mp = &multiState{routes: map[uint64]*mpRoute{1: {cc: extra}}}
	data := bytes.Repeat([]byte{0x12}, 1024)
	frame := wire.StreamFrame{Data: data}
	c.earlyRequests = []EarlyStream{{Data: data}}
	c.earlyFrames = []wire.Frame{frame}
	for _, cc := range []*recovery.Controller{c.recovery, extra} {
		p := recovery.SentPacket{SentAt: time.Now(), Bytes: 1100, AckEliciting: true, InFlight: true, Retransmittable: true, Early: cc == c.recovery, Frames: recovery.OneFrame(frame)}
		if err := cc.OnPacketSent(recovery.Application, p); err != nil {
			t.Fatal(err)
		}
	}
	c.enterDrainingLocked(time.Now())
	if c.earlyRequests != nil || c.earlyFrames != nil {
		t.Fatal("replay sources still retained")
	}
	for _, cc := range []*recovery.Controller{c.recovery, extra} {
		if _, ok := cc.ProbePacket(recovery.Application); ok || cc.BytesInFlight() != 1100 {
			t.Fatal("incorrect retired path state")
		}
	}
}
