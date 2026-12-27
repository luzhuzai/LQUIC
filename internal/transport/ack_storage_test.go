package transport

import (
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// A cumulative ACK can grow past the cache bound after populating its
// entire previous backing array. A later small ACK only touches a prefix.
func TestOversizedAckReleasesPreviousScratch(t *testing.T) {
	c := resetConnection()
	const slots = 128
	c.ackScratch = make([]recovery.SentPacket, 0, slots)
	for i := range slots + 1 {
		f := wire.StreamFrame{StreamID: 3, Offset: uint64(i) * 4096, Data: make([]byte, 4096), Length: true}
		pkt := recovery.SentPacket{Number: uint64(i), Bytes: 4200, SentAt: time.Now(), AckEliciting: true, InFlight: true, Retransmittable: true, Frames: recovery.OneFrame(f)}
		if err := c.recovery.OnPacketSent(recovery.Application, pkt); err != nil {
			t.Fatal(err)
		}
	}
	c.spaces[2].next = slots + 1
	ack := wire.AckFrame{LargestAcked: slots, Ranges: []wire.AckRange{{Smallest: 0, Largest: slots}}}
	if err := c.handleAckLocked(tlsquic.LevelApplication, 2, ack, nil); err != nil {
		t.Fatal(err)
	}
	var retained int
	for _, pkt := range c.ackScratch[:cap(c.ackScratch)] {
		for _, v := range pkt.Frames.Values() {
			retained += len(v.(wire.StreamFrame).Data)
		}
	}
	if retained != 0 || c.recovery.BytesInFlight() != 0 || cap(c.ackScratch) > slots {
		t.Fatalf("retained=%d bytes, flight=%d, scratch cap=%d", retained, c.recovery.BytesInFlight(), cap(c.ackScratch))
	}
}
