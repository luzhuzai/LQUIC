package transport

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestPeerStreamRecyclesMAXStreamsOnlyAfterBothDirectionsClose(t *testing.T) {
	tp := TransportParameters{
		InitialMaxData:                 1024,
		InitialMaxStreamDataBidiRemote: 128,
		InitialMaxStreamDataUni:        128,
		InitialMaxStreamsBidi:          1,
		InitialMaxStreamsUni:           1,
	}
	c := &Connection{
		cfg:                 ConnConfig{Role: Server, TransportParameters: tp},
		streamManager:       streams.NewManager(streams.Config{ReceiveMaxData: tp.InitialMaxData, MaxBufferedBytes: tp.InitialMaxData, MaxStreamBufferedBytes: 128}),
		localMaxStreamsBidi: tp.InitialMaxStreamsBidi,
		localMaxStreamsUni:  tp.InitialMaxStreamsUni,
		bidiStreamAvailable: make(chan struct{}, 1),
		uniStreamAvailable:  make(chan struct{}, 1),
	}
	process := func(frame wire.Frame) error {
		t.Helper()
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.handleFrameLocked(tlsquic.LevelApplication, 2, frame)
	}
	if err := process(wire.StreamFrame{StreamID: 0, Data: []byte("ok"), Fin: true}); err != nil {
		t.Fatal(err)
	}
	st, ok := c.streamManager.Get(0)
	if !ok {
		t.Fatal("peer stream was not opened")
	}
	if err := process(wire.StreamFrame{StreamID: 4, Data: []byte("x"), Fin: true}); err == nil {
		t.Fatal("peer exceeded the initial one-stream limit")
	}

	// FIN alone does not close a bidirectional stream while the local send half
	// remains open. Deliver it to the application, then close our send half.
	if _, err := st.Read(make([]byte, 2)); err != nil {
		t.Fatalf("read peer data: %v", err)
	}
	if st.Complete() {
		t.Fatal("stream completed while its send direction remained open")
	}
	if _, err := st.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.maybeReapStreamLocked(0, st)
	if _, ok := c.streamManager.Get(0); !ok {
		t.Fatal("reclaimed a stream with its FIN still outstanding")
	}
	c.ackStreamFrameLocked(wire.StreamFrame{StreamID: 0, Fin: true})
	c.mu.Unlock()
	if _, ok := c.streamManager.Get(0); ok {
		t.Fatal("completed stream object was not reclaimed")
	}
	if c.localMaxStreamsBidi != 2 {
		t.Fatalf("local bidirectional stream limit = %d, want 2", c.localMaxStreamsBidi)
	}
	if len(c.pending) != 1 {
		t.Fatalf("pending frame count = %d, want one MAX_STREAMS", len(c.pending))
	}
	max, ok := c.pending[0].frame.(wire.MaxStreamsFrame)
	if !ok || !max.Bidirectional || max.Maximum != 2 {
		t.Fatalf("queued frame = %#v, want MAX_STREAMS bidi=2", c.pending[0].frame)
	}
	if err := process(wire.StreamFrame{StreamID: 4, Data: []byte("n"), Fin: true}); err != nil {
		t.Fatalf("peer could not open stream granted by MAX_STREAMS: %v", err)
	}

	if final, ok := c.retiredStreams.finalSize(0); !ok || final != 2 || c.streamManager.ReceiveStreamUsed(0) != 0 || c.streamManager.Consumed() != 2 {
		t.Fatal("retirement must release per-stream state and preserve cumulative credit")
	}
	// The tombstone accepts a matching retransmission and rejects data beyond
	// the final size after the live stream object has been dropped.
	if err := process(wire.StreamFrame{StreamID: 0, Data: []byte("ok"), Fin: true}); err != nil {
		t.Fatalf("matching closed-stream retransmission: %v", err)
	}
	if err := process(wire.StreamFrame{StreamID: 0, Offset: 2, Data: []byte("!")}); err == nil {
		t.Fatal("accepted data beyond the tombstoned final size")
	}
	if err := process(wire.ResetStreamFrame{StreamID: 0, FinalSize: 3}); err == nil {
		t.Fatal("accepted a conflicting RESET_STREAM final size")
	}
}

func TestPeerUnidirectionalResetRecyclesMAXStreams(t *testing.T) {
	tp := TransportParameters{InitialMaxData: 1024, InitialMaxStreamDataUni: 128, InitialMaxStreamsUni: 1}
	c := &Connection{
		cfg:                 ConnConfig{Role: Server, TransportParameters: tp},
		streamManager:       streams.NewManager(streams.Config{ReceiveMaxData: tp.InitialMaxData, MaxBufferedBytes: tp.InitialMaxData, MaxStreamBufferedBytes: 128}),
		localMaxStreamsUni:  tp.InitialMaxStreamsUni,
		bidiStreamAvailable: make(chan struct{}, 1),
		uniStreamAvailable:  make(chan struct{}, 1),
	}
	c.mu.Lock()
	err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.ResetStreamFrame{StreamID: 2, FinalSize: 0})
	c.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	if c.localMaxStreamsUni != 2 {
		t.Fatalf("local unidirectional stream limit = %d, want 2", c.localMaxStreamsUni)
	}
	if _, ok := c.streamManager.Get(2); ok {
		t.Fatal("reset unidirectional stream object was not reclaimed")
	}
}

func TestReadFinalCreditThreshold(t *testing.T) {
	for _, size := range []int{3, 4} {
		c := resetConnection()
		c.cfg.Role = Client
		c.cfg.TransportParameters.InitialMaxData = 8
		c.streamManager = streams.NewManager(streams.Config{ReceiveMaxData: 8, ReceiveMaxStreamData: 8})
		inner, err := c.streamManager.Open(0, true, false)
		if err != nil {
			t.Fatal(err)
		}
		s := &Stream{conn: c, inner: inner}
		if err := inner.Receive(0, make([]byte, size), true); err != nil {
			t.Fatal(err)
		}
		if n, err := s.Read(make([]byte, size)); err != nil || n != size {
			t.Fatal(n, err)
		}
		if final, ok := c.retiredStreams.finalSize(0); !ok || final != uint64(size) {
			t.Fatal("final read failed to retire the stream")
		}
		if size == 3 && len(c.pending) != 0 || size == 4 && (len(c.pending) != 1 || c.pending[0].frame != (wire.MaxDataFrame{Maximum: 12})) {
			t.Fatalf("size %d, unexpected credit frames %v", size, c.pending)
		}
	}
}
