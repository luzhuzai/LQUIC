package transport

import (
	"errors"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestCancelBlockedEarlyReplay(t *testing.T) {
	c := resetConnection()
	c.cfg.Role = Client
	c.cfg.MaxDatagramSize = 1200
	c.state = StateEstablished
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	c.peerMaxStreamsBidi = 1
	c.earlyRequests = []EarlyStream{{Data: make([]byte, 128)}}
	c.earlyCount = 1

	// Replaying at 1-RTT can exhaust the new peer's credit before FIN.
	if err := c.queueSubmittedLocked(tlsquic.LevelApplication); err != nil {
		t.Fatal(err)
	}
	st, ok := c.streamManager.Get(0)
	if !ok || st.SendOffset() != 64 || c.earlyIndex != 0 {
		t.Fatal("expected the second half of the submission to be blocked")
	}
	if n, err := c.SendStream(0, []byte("x"), false); n != 0 || !errors.Is(err, streams.ErrStreamClosed) {
		t.Fatalf("application write on reserved send half returned %d, %v", n, err)
	}
	if err := c.resetSendLocked(st, 42, nil); err != nil {
		t.Fatal(err)
	}
	if err := c.queueSubmittedLocked(tlsquic.LevelApplication); err != nil {
		t.Fatal(err)
	}
	if c.earlyIndex != c.earlyCount || c.earlyRequests != nil {
		t.Fatal("canceled submission still blocks subsequent streams")
	}
	for _, q := range c.pending {
		if _, ok := q.frame.(wire.StreamFrame); ok {
			t.Fatal("canceled stream data still queued")
		}
	}
}
