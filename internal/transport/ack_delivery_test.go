package transport

import (
	"fmt"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func deliveredPacket(id, start uint64, data []byte, fin bool) recovery.SentPacket {
	f := newFlightStream(wire.StreamFrame{StreamID: id, Offset: start, Data: data, Fin: fin})
	return recovery.SentPacket{Frames: recovery.OneFrame(f)}
}

func TestAckDeliveryBoundaries(t *testing.T) {
	c := resetConnection()
	open := func(id uint64) *streams.Stream {
		s, err := c.streamManager.Open(id, false, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, n, err := s.WriteWithFIN([]byte("abcdef"), true); n != 6 || err != nil {
			t.Fatalf("write %d %v", n, err)
		}
		return s
	}
	a, b := open(3), open(7)
	c.applyAcknowledgedLocked([]recovery.SentPacket{
		deliveredPacket(3, 0, []byte("a"), false),
		deliveredPacket(3, 1, []byte("b"), false),
		deliveredPacket(7, 2, []byte("cd"), false),
		deliveredPacket(7, 4, []byte("ef"), false),
		deliveredPacket(7, 6, nil, true),
		deliveredPacket(3, 3, []byte("de"), false),
		deliveredPacket(3, 5, []byte("f"), true),
	})
	if a.Complete() || b.Complete() || !a.NeedsData(2, 3, false) || !b.NeedsData(0, 2, false) ||
		a.NeedsData(0, 2, false) || a.NeedsData(3, 6, true) || b.NeedsData(2, 6, true) {
		t.Fatal("ACKs lost a FIN, crossed a stream boundary or covered a gap")
	}
	packed := recovery.OneFrame(wire.HandshakeDoneFrame{})
	packed.Expand(2)[0] = wire.StreamFrame{StreamID: 3, Offset: 2, Data: []byte("c")}
	c.applyAcknowledgedLocked([]recovery.SentPacket{
		deliveredPacket(7, 0, []byte("ab"), false),
		{Frames: packed},
	})
	if !a.Complete() || !b.Complete() || !c.handshakeConfirmed {
		t.Fatal("lost a control frame or failed to fill a delivery gap")
	}
}

// Include the cost of recycling the frame carriers. Advance the stream on
// every turn so the range bookkeeping represents new delivery.
func BenchmarkAckDelivery(b *testing.B) {
	for _, n := range []int{1, 16, 128} {
		b.Run(fmt.Sprintf("%d", n), func(b *testing.B) {
			c := resetConnection()
			c.streamManager = streams.NewManager(streams.Config{SendMaxData: 1 << 60, SendMaxStreamData: 1 << 60})
			s, err := c.streamManager.Open(3, false, true)
			if err != nil {
				b.Fatal(err)
			}
			const size = 1400
			data := make([]byte, size*n)
			acks := make([]recovery.SentPacket, n)
			b.ReportAllocs()
			for b.Loop() {
				offset, written, err := s.Write(data)
				if written != len(data) || err != nil {
					b.Fatalf("write %d %v", written, err)
				}
				for i := range acks {
					acks[i] = deliveredPacket(3, offset+uint64(i*size), data[i*size:(i+1)*size], false)
				}
				c.applyAcknowledgedLocked(acks)
			}
		})
	}
}
