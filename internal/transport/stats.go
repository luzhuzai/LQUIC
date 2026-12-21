package transport

import (
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
	"math/bits"
	"time"
)

// ConnectionStats is a point-in-time snapshot. Unless noted, counts cover
// all packet number spaces, key generations and paths. LostPackets counts packets
// declared lost, even if they are later acknowledged. BytesSent includes
// protected packet headers and payloads handed to the UDP output queue.
type ConnectionStats struct {
	Performance *PerformanceStats
	// SocketBuffers describes the initial endpoint at connection setup.
	SocketBuffers                                  udpio.BufferStats
	MTUProbes, MTUProbeLosses, MTUFallbacks        uint64
	MaxPacketSize                                  int
	State                                          ConnState
	Version                                        uint32
	PacketsSent, BytesSent                         uint64
	PacketsReceived, BytesReceived                 uint64
	LostPackets, PTOProbes, AuthenticationFailures uint64
	KeyUpdates                                     uint64
	DatagramsDropped                               uint64 // inbound DATAGRAMs dropped due to a full receive queue
	KeepAliveProbes                                uint64 // PING frames queued due to inactivity
	// Gauges refer to the current control path. Use Paths for the other
	// paths' RTT and in-flight measurements.
	LatestRTT, SmoothedRTT, MinRTT, RTTVariance time.Duration
	CongestionWindow, BytesInFlight             int
	PacingBytesPerSecond                        float64
	ECNEnabled                                  bool
	// ActiveCongestionControl names the sender's current algorithm on the
	// control path, including when configured with "auto".
	ActiveCongestionControl string
	// CongestionSwitches counts automatic changes on the current control
	// path since its congestion controller was initialized or reset.
	CongestionSwitches uint64
}

// Stats returns counters and timing estimates without exposing live state,
// connection identifiers, traffic secrets, or application payloads.
func (c *Connection) Stats() ConnectionStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	if c.perf != nil {
		snapshot := *c.perf
		s.Performance = &snapshot
	}
	s.SocketBuffers = c.cfg.SocketBuffers
	s.MaxPacketSize = c.packetLimit()
	s.Version, s.State = uint32(c.cfg.Version), c.state
	s.KeyUpdates = c.keyUpdate.updateCount
	s.AuthenticationFailures = c.failedAuth
	s.BytesSent = c.bytesSent
	cc := c.recovery
	if r := c.activeRouteLocked(); r != nil {
		cc = r.cc
	}
	if cc != nil {
		s.LatestRTT, s.SmoothedRTT, s.MinRTT, s.RTTVariance = cc.RTT.Latest, cc.RTT.Smoothed, cc.RTT.Min, cc.RTT.Variance
		s.CongestionWindow, s.BytesInFlight = cc.Congestion.Window, cc.BytesInFlight()
		s.ActiveCongestionControl = cc.ActiveCongestionControl()
		s.CongestionSwitches = cc.CongestionSwitches()
		s.PacingBytesPerSecond = cc.PacingRate()
		s.ECNEnabled = c.cfg.EnableECN && cc.ECNEnabled()
	}
	return s
}

// DurationHistogram uses cumulative observation counts per disjoint
// power-of-two microsecond bucket. The last bucket includes overflow.
type DurationHistogram struct {
	Buckets    [24]uint64
	Total, Max time.Duration
}

func (h *DurationHistogram) record(d time.Duration) {
	d = max(0, d)
	h.Buckets[min(len(h.Buckets)-1, bits.Len64(uint64(d/time.Microsecond)))]++
	h.Total += d
	h.Max = max(h.Max, d)
}

// PerformanceStats is collected only when enabled at connection creation.
// StreamLockWait includes uncontended acquisitions for opening, writing and
// receiving. ReadyHigh counts distinct streams in a managed ready batch.
// QueueHigh counts pending frames, including control frames.
// QueueDelay measures the first pending application frame until composition.
type PerformanceStats struct {
	StreamLockWait, StreamCreditWait                                               DurationHistogram
	QueueDelay, AlarmDelay, WriteWait, ReadWait, SocketWrite                       DurationHistogram
	ReadyHigh, QueueHigh, MaxOutputBatch                                           int
	QueueFull, FlowBlocked, CongestionBlocked, PacingBlocked, AmplificationBlocked uint64
	Frames, ACKOnly, EmptyFIN, StreamBytes, RetransmitQueuedBytes                  uint64
}

func (c *Connection) notePacketLocked(frames []wire.Frame, inFlight bool) {
	p := c.perf
	p.Frames += uint64(len(frames))
	p.MaxOutputBatch = max(p.MaxOutputBatch, len(c.out))
	if !inFlight && len(frames) == 1 {
		switch frames[0].(type) {
		case wire.AckFrame, *wire.AckFrame, wire.PathAckFrame:
			p.ACKOnly++
		}
	}
	for _, frame := range frames {
		if sf, ok := outgoingStream(frame); ok {
			p.StreamBytes += uint64(len(sf.Data))
			if sf.Fin && len(sf.Data) == 0 {
				p.EmptyFIN++
			}
		}
	}
}

// PerformanceEnabled is immutable for the connection lifetime.
func (c *Connection) PerformanceEnabled() bool { return c.perf != nil }
func (c *Connection) RecordSocketWrite(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.perf != nil {
		c.perf.SocketWrite.record(d)
	}
}
func (c *Connection) recordWait(start time.Time, write bool) {
	d := time.Since(start)
	c.mu.Lock()
	defer c.mu.Unlock()
	if write {
		c.perf.WriteWait.record(d)
	} else {
		c.perf.ReadWait.record(d)
	}
}
