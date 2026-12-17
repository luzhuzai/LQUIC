package transport

import (
	"github.com/luzhuzai/LQUIC/internal/wire"
	"time"
)

// A tuning epoch starts at the previous credit grant. Growth requires two
// successive consumption samples and a real RTT observation. The buffer
// budget, not the peer's highest transmitted offset, caps the window.
type receiveWindow struct {
	size, last uint64
	at         time.Time
}

func (w *receiveWindow) advance(now time.Time, rtt time.Duration, limit, consumed, initial, budget uint64, quarter, reading bool) uint64 {
	if initial == 0 {
		return limit
	}
	size := max(initial, w.size)
	remaining := size / 2
	if quarter {
		remaining = size - size/4
	}
	if consumed+remaining < limit {
		return limit
	}
	if reading && rtt > 0 && !w.at.IsZero() && now.After(w.at) && now.Sub(w.at) <= rtt && consumed >= w.last && consumed-w.last >= max(1, size/4) && budget > size {
		size = min(size*2, budget, wire.MaxVarInt)
	}
	w.last, w.size = consumed, size
	if reading {
		w.at = now
	} else {
		w.at = time.Time{}
	}
	return min(wire.MaxVarInt, consumed+size)
}
func (c *Connection) receiveLimitLocked(stID uint64, connection bool, limit, consumed, initial uint64, reading bool) uint64 {
	if initial == 0 || consumed+initial/2 < limit && !c.cfg.AutoTuneReceiveWindow {
		return limit
	}
	if !c.cfg.AutoTuneReceiveWindow {
		return min(wire.MaxVarInt, consumed+initial)
	}
	budget := c.cfg.Streams.MaxBufferedBytes
	w := &c.connWindow
	if !connection {
		budget = min(budget, c.cfg.Streams.MaxStreamBufferedBytes)
		if c.streamWindows == nil {
			c.streamWindows = make(map[uint64]*receiveWindow)
		}
		if c.streamWindows[stID] == nil {
			if consumed+initial < limit || consumed < initial/4 {
				return limit
			}
			c.streamWindows[stID] = new(receiveWindow)
		}
		w = c.streamWindows[stID]
	}
	var rtt time.Duration
	if c.recovery != nil && c.recovery.RTT.Latest > 0 {
		rtt = c.recovery.RTT.Smoothed
	}
	return w.advance(time.Now(), rtt, limit, consumed, initial, budget, c.cfg.QuarterWindowUpdates, reading)
}
