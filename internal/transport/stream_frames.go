package transport

import "github.com/luzhuzai/LQUIC/internal/wire"

// A partial write can exhaust both limits in a single operation. Advertise
// each once per limit so retrying a blocked Write does not flood the peer.
func (c *Connection) notifyBlockedLocked(id uint64) bool {
	conn, stream, reportConn, reportStream := c.streamManager.NewlyBlocked(id)
	if reportConn {
		c.queueAppLocked(wire.DataBlockedFrame{Limit: conn})
	}
	if reportStream {
		c.queueAppLocked(wire.StreamDataBlockedFrame{StreamID: id, Limit: stream})
	}
	return reportConn || reportStream
}

// A lost copy or a queued probe can outlive the stream state that caused
// it to be sent. Check immediately before transmission on every path.
func (c *Connection) frameObsoleteLocked(frame wire.Frame) bool {
	if f, ok := outgoingStream(frame); ok {
		st, ok := c.streamManager.Get(f.StreamID)
		return !ok || !st.NeedsData(f.Offset, f.Offset+uint64(len(f.Data)), f.Fin)
	}
	switch f := frame.(type) {
	case wire.ResetStreamFrame:
		st, ok := c.streamManager.Get(f.StreamID)
		return !ok || !st.NeedsReset(0)
	case wire.ResetStreamAtFrame:
		st, ok := c.streamManager.Get(f.StreamID)
		return !ok || !st.NeedsReset(f.ReliableSize)
	case wire.DataBlockedFrame:
		limit, _, _ := c.streamManager.SendUsage()
		return f.Limit != limit
	case wire.StreamDataBlockedFrame:
		st, ok := c.streamManager.Get(f.StreamID)
		return !ok || st.SendClosed() || f.Limit != c.streamManager.SendStreamLimit(f.StreamID)
	case wire.StreamsBlockedFrame:
		if f.Bidirectional {
			return f.Limit != c.peerMaxStreamsBidi
		}
		return f.Limit != c.peerMaxStreamsUni
	case wire.MaxDataFrame:
		limit, _, _ := c.streamManager.ReceiveUsage()
		return f.Maximum < limit
	case wire.MaxStreamDataFrame:
		st, ok := c.streamManager.Get(f.StreamID)
		if !ok {
			return true
		}
		_, final := st.ReceiveFinalSize()
		return final || f.Maximum < c.streamManager.ReceiveStreamLimit(f.StreamID)
	case wire.MaxStreamsFrame:
		if f.Bidirectional {
			return f.Maximum < c.localMaxStreamsBidi
		}
		return f.Maximum < c.localMaxStreamsUni
	}
	return false
}
