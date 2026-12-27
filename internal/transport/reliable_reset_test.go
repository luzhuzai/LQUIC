package transport

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func resetConnection() *Connection {
	tp := TransportParameters{InitialMaxData: 64, InitialMaxStreamDataUni: 64, InitialMaxStreamDataBidiRemote: 64, InitialMaxStreamsUni: 1, InitialMaxStreamsBidi: 1, ResetStreamAt: true}
	return &Connection{
		cfg:                ConnConfig{Role: Server, TransportParameters: tp},
		localMaxStreamsUni: tp.InitialMaxStreamsUni, localMaxStreamsBidi: tp.InitialMaxStreamsBidi,
		hasPeerTP: true, peerTP: tp,
		recovery:      recovery.New(1200, time.Millisecond*25),
		streamManager: streams.NewManager(streams.Config{ReceiveMaxData: tp.InitialMaxData, MaxStreamBufferedBytes: 64, SendMaxData: 64, SendMaxStreamData: 64}),
	}
}

func TestResetStreamAtTransportParameter(t *testing.T) {
	p := TransportParameters{ResetStreamAt: true}
	data, err := EncodeTransportParameters(p, ClientParameters)
	if err != nil || !bytes.Contains(data, []byte{0x1d, 0}) {
		t.Fatalf("parameter missing or wrong width %x %v", data, err)
	}
	for _, tc := range []struct {
		raw  []byte
		want bool
	}{
		{[]byte{0x0f, 0, 0x1d, 0}, true},
		{[]byte{0x0f, 0, 0x1d, 1, 0}, false},
		{[]byte{0x0f, 0, 0x1d, 0, 0x1d, 0}, false},
	} {
		parsed, err := ParseTransportParameters(tc.raw, ClientParameters)
		if tc.want && (err != nil || !parsed.ResetStreamAt) || !tc.want && !errors.Is(err, ErrTransportParameter) {
			t.Fatalf("%x -> %v, %v", tc.raw, parsed.ResetStreamAt, err)
		}
	}
	if resumptionTPCompatible(p, TransportParameters{}) || !resumptionTPCompatible(p, p) {
		t.Fatal("reset support not remembered for 0-RTT")
	}
}

func TestIncomingResetErrorsAndReorderedFrames(t *testing.T) {
	c := resetConnection()
	f := wire.ResetStreamAtFrame{StreamID: 2, ErrorCode: 7, FinalSize: 32, ReliableSize: 4}
	deliver := func(frame wire.Frame) error { return c.handleFrameLocked(tlsquic.LevelApplication, 2, frame) }
	c.cfg.TransportParameters.ResetStreamAt = false
	if err := deliver(f); err == nil {
		t.Fatal("accepted unnegotiated reset")
	}
	c.cfg.TransportParameters.ResetStreamAt = true
	if err := c.handleFrameLocked(tlsquic.LevelHandshake, 1, f); err == nil {
		t.Fatal("accepted reset at handshake level")
	}
	if err := c.handleFrameLocked(tlsquic.LevelEarly, 2, f); err != nil {
		t.Fatal(err)
	}
	if err := deliver(wire.StreamFrame{StreamID: 2, Data: []byte("head")}); err != nil {
		t.Fatal(err)
	}
	r, err := c.AcceptUniStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if n, err := r.Read(make([]byte, 32)); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	if _, ok := c.streamManager.Get(2); ok {
		t.Fatal("read prefix was not reclaimed")
	}
	if err := deliver(f); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		frame wire.Frame
		want  uint64
	}{
		{wire.ResetStreamFrame{StreamID: 2, FinalSize: 32, ErrorCode: 6}, 5},
		{wire.ResetStreamFrame{StreamID: 2, FinalSize: 33, ErrorCode: 7}, 6},
		{wire.ResetStreamAtFrame{StreamID: 2, ErrorCode: 7, FinalSize: 32, ReliableSize: 33}, 7},
		{wire.ResetStreamAtFrame{StreamID: 6, FinalSize: 65}, 3},
		{wire.ResetStreamAtFrame{StreamID: 3}, 5},
	} {
		if err := deliver(tc.frame); err == nil || errorCode(err) != tc.want {
			t.Errorf("%#v: got %v (%x), want %x", tc.frame, err, errorCode(err), tc.want)
		}
	}
}

func TestResetTrimsPTOAndPendingUntilAcknowledged(t *testing.T) {
	c := resetConnection()
	s, err := c.streamManager.Open(3, false, true)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("abcdefgh")
	if _, n, err := s.Write(data); err != nil || n != 8 {
		t.Fatal(n, err)
	}
	if _, err = s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	frame := wire.StreamFrame{StreamID: 3, Data: data, Fin: true, Length: true}
	packet := recovery.SentPacket{Number: 0, Bytes: 1200, AckEliciting: true, InFlight: true, SentAt: time.Now(), Retransmittable: true, Frames: recovery.OneFrame(frame)}
	if err = c.recovery.OnPacketSent(recovery.Application, packet); err != nil {
		t.Fatal(err)
	}
	c.spaces[2].next = 1
	c.pending = []queuedFrame{
		{level: tlsquic.LevelApplication, frame: frame},
		{level: tlsquic.LevelApplication, frame: wire.StreamFrame{StreamID: 3, Offset: 6, Data: data[6:]}},
		{level: tlsquic.LevelApplication, frame: wire.PingFrame{}},
	}
	for _, n := range []uint64{6, 4} {
		if err := c.resetSendLocked(s, 5, &n); err != nil {
			t.Fatal(err)
		}
		if len(c.pending) != 3 {
			t.Fatal("pending suffix or superseded reset retained", c.pending)
		}
		reset := wire.ResetStreamAtFrame{StreamID: 3, FinalSize: 8, ErrorCode: 5, ReliableSize: n}
		if c.pending[2].frame != reset {
			t.Fatal(c.pending[2].frame)
		}
		probe, ok := c.recovery.ProbePacket(recovery.Application)
		if !ok || len(probe.Frames.Values()) != 1 || c.recovery.BytesInFlight() != 1200 {
			t.Fatal("bad PTO candidate", probe)
		}
		for _, v := range []any{probe.Frames.Values()[0], c.pending[0].frame} {
			p := v.(wire.StreamFrame)
			if !bytes.Equal(data[:n], p.Data) || p.Fin {
				t.Fatal("untrimmed frame", p)
			}
		}
	}
	c.ackStreamFrameLocked(c.pending[2].frame)
	if s.Complete() {
		t.Fatal("prefix not yet acknowledged")
	}
	if err = c.handleAckLocked(tlsquic.LevelApplication, 2, wire.AckFrame{LargestAcked: 0, Ranges: []wire.AckRange{{Smallest: 0, Largest: 0}}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := c.streamManager.Get(3); ok || !s.Complete() || c.recovery.BytesInFlight() != 0 {
		t.Fatal("stream not reaped after prefix ACK")
	}
}

func TestStopSendingProtectsApplicationPrefix(t *testing.T) {
	for _, n := range []uint64{0, 3} {
		c := resetConnection()
		s, err := c.streamManager.Open(3, false, true)
		if err != nil {
			t.Fatal(err)
		}
		s.Write([]byte("abcdef"))
		if err = s.SetReliableSize(n); err != nil {
			t.Fatal(err)
		}
		if err = c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.StopSendingFrame{StreamID: 3, ErrorCode: 8}); err != nil {
			t.Fatal(err)
		}
		if len(c.pending) != 1 || c.pending[0].frame != (wire.ResetStreamAtFrame{StreamID: 3, ErrorCode: 8, FinalSize: 6, ReliableSize: n}) {
			t.Fatal(c.pending)
		}
		if code, ok := s.StopCode(); !ok || code != 8 {
			t.Fatal(code, ok)
		}
		if _, _, err := s.Write([]byte("x")); !errors.Is(err, streams.ErrStopped) {
			t.Fatal(err)
		}
	}
}

func TestReceiveCreditBasedOnConsumption(t *testing.T) {
	c := resetConnection()
	deliver := func(offset uint64, n int) error {
		return c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.StreamFrame{StreamID: 2, Offset: offset, Data: make([]byte, n)})
	}
	if err := deliver(63, 1); err != nil {
		t.Fatal(err)
	}
	if err := deliver(0, 63); err != nil {
		t.Fatal(err)
	}
	s, err := c.AcceptUniStream(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 32; i++ {
		if n, err := s.Read(make([]byte, 1)); n != 1 || err != nil {
			t.Fatal(n, err)
		}
		if i < 32 && len(c.pending) > 0 {
			t.Fatalf("released credit too early after %d byte(s)", i)
		}
	}
	if len(c.pending) != 2 || c.pending[0].frame != (wire.MaxDataFrame{Maximum: 96}) || c.pending[1].frame != (wire.MaxStreamDataFrame{StreamID: 2, Maximum: 96}) {
		t.Fatal(c.pending)
	}
	if err := deliver(64, 32); err != nil {
		t.Fatal(err)
	}
	if err := deliver(96, 1); err == nil || errorCode(err) != 3 {
		t.Fatal(err)
	}
}

func TestBoundedClosedStreamAccounting(t *testing.T) {
	c := resetConnection()
	const count = maxClosedStreams + 17
	for i := uint64(0); i < count; i++ {
		id := 2 + 4*i
		if err := c.receiveResetLocked(tlsquic.LevelApplication, id, 10, 1, 0); err != nil {
			t.Fatal(i, err)
		}
		if _, err := c.AcceptUniStream(t.Context()); err != nil {
			t.Fatal(err)
		}
		c.pending = nil
	}
	if c.retiredStreams.count != maxClosedStreams || len(c.retiredStreams.recent) != 2 || len(c.resetCodes) != maxClosedStreams || len(c.retiredStreams.byType[2]) != 1 || c.streamManager.ReceiveStreamUsed(2) != 0 {
		t.Fatal("retired stream details were retained")
	}
	if err := c.receiveResetLocked(tlsquic.LevelApplication, 2, 10, 1, 0); err != nil {
		t.Fatal(err)
	}
	if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.StreamFrame{StreamID: 2, Data: []byte("a")}); err != nil {
		t.Fatal(err)
	}
	if _, _, used := c.streamManager.ReceiveUsage(); used != count || c.streamManager.Consumed() != count || c.incoming[1].accepted != c.incoming[1].opened {
		t.Fatal("replay changed cumulative accounting", used, c.streamManager.Consumed())
	}
}

func TestRetiredRangesAndSlowAccept(t *testing.T) {
	var retired retiredStreams
	for _, id := range rand.New(rand.NewPCG(10, 12)).Perm(4096) {
		if retired.contains(uint64(id)) {
			t.Fatalf("premature retirement of %d", id)
		}
		retired.add(uint64(id), uint64(id)+1)
		if !retired.contains(uint64(id)) {
			t.Fatal(id)
		}
	}
	for _, a := range retired.byType {
		if len(a) != 1 || a[0] != (retiredStreamRange{0, 1023}) {
			t.Fatal(a)
		}
	}
	c := resetConnection()
	for i := uint64(0); i < maxReapedIncoming+1; i++ {
		if err := c.receiveResetLocked(tlsquic.LevelApplication, 2+4*i, 0, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.reapedIncoming) != maxReapedIncoming || c.localMaxStreamsUni != maxReapedIncoming+1 {
		t.Fatal("continued granting stream credit without acceptance")
	}
	if err := c.receiveResetLocked(tlsquic.LevelApplication, 2+4*c.localMaxStreamsUni, 0, 0, 0); !errors.Is(err, errStreamLimit) {
		t.Fatal(err)
	}
	for i := 0; i < maxReapedIncoming+1; i++ {
		if _, err := c.AcceptUniStream(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	if c.localMaxStreamsUni != maxReapedIncoming+2 {
		t.Fatal("credit not restored after accept")
	}
}

func TestFinalSizeFIFOAcrossWrap(t *testing.T) {
	var r retiredStreams
	ids := rand.New(rand.NewPCG(15, 42)).Perm(3*maxClosedStreams + 11)
	for _, id := range ids {
		r.add(uint64(id), uint64(id*3))
	}
	for i, id := range ids {
		final, ok := r.finalSize(uint64(id))
		if !r.contains(uint64(id)) || ok != (i >= len(ids)-maxClosedStreams) || ok && final != uint64(id*3) {
			t.Fatal(i, id, final, ok)
		}
	}
}
