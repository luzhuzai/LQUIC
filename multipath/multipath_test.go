package multipath

import (
	"testing"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestManagerPathLifecycleAndSelection(t *testing.T) {
	cfg, err := NewClientConfig(3, MinRTT)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewManager(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path, err := m.AddPath()
	if err != nil || path != 1 {
		t.Fatalf("AddPath() = %d, %v; want path 1", path, err)
	}
	if err := m.SetPathMetrics(path, 4_000_000, 10, 0); err != nil {
		t.Fatal(err)
	}
	if err := m.Validate(path); err != nil {
		t.Fatal(err)
	}
	got, err := m.SelectPath()
	if err != nil || got.ID != path {
		t.Fatalf("SelectPath() = %+v, %v; want path %d", got, err, path)
	}
	if err := m.Abandon(path); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SelectPath(); err != nil {
		t.Fatalf("path 0 should remain available: %v", err)
	}
}

func TestPathControlFrameEncoding(t *testing.T) {
	encoded, err := EncodePathAbandon(3, 0x1234)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := wire.ParseFrames(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("ParseFrames returned %d frames, want 1", len(frames))
	}
	got, ok := frames[0].(wire.PathAbandonFrame)
	if !ok || got.PathID != 3 || got.ErrorCode != 0x1234 {
		t.Fatalf("decoded frame = %#v; want PATH_ABANDON(path=3, code=0x1234)", frames[0])
	}

	encoded, err = EncodeMaxPathID(7)
	if err != nil {
		t.Fatal(err)
	}
	frames, err = wire.ParseFrames(encoded)
	if err != nil {
		t.Fatal(err)
	}
	max, ok := frames[0].(wire.MaxPathIDFrame)
	if !ok || max.Maximum != 7 {
		t.Fatalf("decoded frame = %#v; want MAX_PATH_ID(7)", frames[0])
	}
}
