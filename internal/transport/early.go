package transport

import (
	"errors"

	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// Used0RTT reports whether this connection carried accepted early stream data.
// A resumed TLS session alone does not imply that the server accepted 0-RTT.
func (c *Connection) Used0RTT() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.state == StateEstablished && (c.earlyAttempted && !c.earlyRejected || c.acceptedEarly)
}

// EarlyStream returns the bidirectional stream for the zero-based submission
// index. The stream's send direction was closed by the original submission.
func (c *Connection) EarlyStream(index int) (*Stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cfg.Role != Client || index < 0 || index >= c.earlyCount || c.state != StateEstablished {
		return nil, errors.New("transport: early stream is unavailable")
	}
	st, ok := c.streamManager.Get(uint64(index) * 4)
	if !ok {
		return nil, errStreamState
	}
	return &Stream{conn: c, inner: st}, nil
}

// queueSubmittedLocked fragments replay-safe submissions and resumes when
// MAX_DATA, MAX_STREAM_DATA or MAX_STREAMS grants additional credit. Keep the
// original bytes until TLS decides whether the server accepted early data.
func (c *Connection) queueSubmittedLocked(level tlsquic.EncryptionLevel) error {
	for c.earlyIndex < c.earlyCount && len(c.pending) < 128 {
		i := c.earlyIndex
		id := uint64(i) * 4
		st, ok := c.streamManager.Get(id)
		if !ok {
			if c.retiredStreams.contains(id) {
				c.earlyIndex++
				continue
			}
			if c.openedLocalBidi >= c.peerMaxStreamsBidi {
				break
			}
			var err error
			st, err = c.openEarlyBidiStreamLocked()
			if err != nil {
				return err
			}
		}
		if _, stopped := st.StopCode(); stopped || st.SendClosed() {
			c.earlyIndex++
			continue
		}
		data := c.earlyRequests[i].Data
		off := st.SendOffset()
		end := min(int(off)+min(1200, c.cfg.MaxDatagramSize)-128, len(data))
		_, n, err := st.Write(data[off:end])
		if errors.Is(err, streams.ErrWouldBlock) {
			if level == tlsquic.LevelApplication {
				c.notifyBlockedLocked(id)
			}
			break
		}
		if err != nil {
			return err
		}
		fin := off+uint64(n) == uint64(len(data))
		if fin {
			if _, err = st.CloseWrite(); err != nil {
				return err
			}
			c.earlyIndex++
		}
		c.pending = append(c.pending, queuedFrame{level: level, frame: wire.StreamFrame{StreamID: id, Offset: off, Data: data[off : off+uint64(n)], Length: true, Fin: fin}})
	}
	if c.earlyIndex == c.earlyCount && level == tlsquic.LevelApplication {
		c.earlyRequests = nil
		c.wakeOpenersLocked(0)
	}
	return nil
}
