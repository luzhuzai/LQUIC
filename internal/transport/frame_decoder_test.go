package transport

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestDecoderAckElicitation(t *testing.T) {
	var d wire.FrameDecoder
	frames, err := d.Parse([]byte{2, 0, 0, 0, 0, 0x0b, 0, 0, 2, 0, 0, 0, 0, 0x0a, 4, 0})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Release()
	if len(frames) != 4 {
		t.Fatalf("got %d frames", len(frames))
	}
	c := resetConnection()
	for i, frame := range frames {
		if got, want := ackElicits(frame), i%2 == 1; got != want {
			t.Fatalf("frame %d (%T) elicitation %v, want %v", i, frame, got, want)
		}
		// Reject ACK in 0-RTT and STREAM at Handshake for both cached
		// and additional frames without changing connection state.
		level := tlsquic.LevelEarly
		if i%2 == 1 {
			level = tlsquic.LevelHandshake
		}
		if err := c.handleFrameLocked(level, 2, frame); err == nil {
			t.Fatalf("accepted frame %d (%T) at invalid level", i, frame)
		}
	}
}
