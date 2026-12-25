package transport

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestTurnBudgetForValidatedBulk(t *testing.T) {
	st, _ := queuedStream(t, 1<<20)
	c := st.conn
	c.recovery.Congestion.Window = 1 << 20
	data := make([]byte, 1400)
	for i := range batchSlots + 1 {
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.StreamFrame{StreamID: 0, Offset: uint64(i * len(data)), Data: data}})
	}
	check := func(packets, bytes int) {
		t.Helper()
		if got, lim := c.sendTurnBudget(); got != packets || lim != bytes {
			t.Fatalf("got %d packets, %d B, want %d packets, %d B", got, lim, packets, bytes)
		}
	}
	c.mtu.confirmed = standardPayload
	check(bulkSlots, 48<<10)
	c.mtu.confirmed = 2048
	check(batchSlots, batchSlots*2048)
	c.mtu.confirmed = largePayload
	check(batchSlots, batchSlots*largePayload)
	c.mp = new(multiState)
	check(batchSlots, 24<<10)
	c.mp = nil
	c.recovery.Congestion.Window = 2400
	check(bulkSlots, 48<<10)
	c.recovery.Congestion.Window = 1 << 20
	c.pending = c.pending[:batchSlots-1]
	check(batchSlots, 24<<10)
	c.pending = c.pending[:batchSlots]
	check(batchSlots, batchSlots*largePayload)
	for i := range c.pending {
		c.pending[i].frame = wire.PingFrame{}
	}
	check(batchSlots, 24<<10)
}
