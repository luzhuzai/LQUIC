package lquic_test

import (
	"bytes"
	"errors"
	"io"
	"testing"

	lquic "github.com/luzhuzai/LQUIC"
)

type priorityRecorder struct {
	urgency     uint8
	incremental bool
	called      bool
}

func (*priorityRecorder) ID() uint64 { return 4 }

func (p *priorityRecorder) SetPriority(urgency uint8, incremental bool) error {
	p.urgency, p.incremental, p.called = urgency, incremental, true
	return nil
}

func TestConfigureVersionsValidatesNativeConfig(t *testing.T) {
	config := &lquic.QUICConfig{}
	if err := lquic.ConfigureVersions(config, lquic.QUICVersion2); err != nil {
		t.Fatal(err)
	}
	if config.QUICVersion != lquic.QUICVersion2 {
		t.Fatalf("configured version = %#x", config.QUICVersion)
	}
	for _, versions := range [][]uint32{nil, {lquic.QUICVersion1, lquic.QUICVersion1}, {123}} {
		if err := lquic.ConfigureVersions(config, versions...); err == nil {
			t.Fatalf("ConfigureVersions(%v) unexpectedly succeeded", versions)
		}
	}
	if err := lquic.ConfigureVersions(nil, lquic.QUICVersion1); err == nil {
		t.Fatal("nil configuration unexpectedly succeeded")
	}
}

func TestExtensionConfigHelpers(t *testing.T) {
	config := &lquic.QUICConfig{}
	if err := lquic.EnableDatagrams(config); err != nil {
		t.Fatal(err)
	}
	if !config.EnableDatagrams || config.MaxDatagramFrameSize == 0 {
		t.Fatalf("datagram configuration was not enabled: %+v", config)
	}
	if err := lquic.EnableDatagrams(nil); err == nil {
		t.Fatal("nil datagram configuration unexpectedly succeeded")
	}
	if err := lquic.EnableReliableStreamReset(config); err != nil || !config.EnableReliableStreamReset {
		t.Fatalf("reliable reset not enabled: %v", err)
	}
	if lquic.EnableReliableStreamReset(nil) == nil {
		t.Fatal("nil reset configuration accepted")
	}
}

func TestSetStreamPriorityValidatesAndAppliesPriority(t *testing.T) {
	stream := &priorityRecorder{}
	if err := lquic.SetStreamPriority(stream, 2, true); err != nil {
		t.Fatal(err)
	}
	if !stream.called || stream.urgency != 2 || !stream.incremental {
		t.Fatalf("priority not applied: %+v", stream)
	}
	if err := lquic.SetStreamPriority(stream, 8, false); err == nil {
		t.Fatal("urgency above 7 unexpectedly succeeded")
	}
	if err := lquic.SetStreamPriority(nil, 0, false); err == nil {
		t.Fatal("nil stream unexpectedly succeeded")
	}
	if err := lquic.SetStreamPriority(unsupportedPriorityStream{}, 0, false); !errors.Is(err, lquic.ErrUnsupportedExtension) {
		t.Fatalf("unsupported stream error = %v", err)
	}
}

type unsupportedPriorityStream struct{}

func (unsupportedPriorityStream) ID() uint64 { return 0 }

func TestReliableResetOverUDP(t *testing.T) {
	q := &lquic.QUICConfig{EnableReliableStreamReset: true, InitialMaxStreamsUni: 1, InitialMaxData: 512, InitialMaxStreamDataUni: 256}
	ctx, _, from, to := newNativePair(t, q, q)
	if !from.SupportsReliableStreamReset() || !to.SupportsReliableStreamReset() {
		t.Fatal("missing reliable stream reset negotiation")
	}
	s, err := from.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	prefix := []byte("session-id")
	if _, err = s.Write(prefix); err != nil {
		t.Fatal(err)
	}
	if err = s.SetReliableSize(uint64(len(prefix))); err != nil {
		t.Fatal(err)
	}
	if err = s.CancelWrite(17); err != nil {
		t.Fatal(err)
	}
	rx, err := to.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	type readResult struct {
		data []byte
		err  error
	}
	done := make(chan readResult, 1)
	go func() { data, e := io.ReadAll(rx); done <- readResult{data, e} }()
	select {
	case r := <-done:
		if !bytes.Equal(r.data, prefix) || !errors.Is(r.err, lquic.ErrStreamReset) {
			t.Fatalf("got %q %v", r.data, r.err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if code, ok := rx.ResetCode(); !ok || code != 17 {
		t.Fatal(code, ok)
	}
	if n, ok := rx.ReceiveFinalSize(); !ok || n != uint64(len(prefix)) {
		t.Fatal(n, ok)
	}
	// Both stream and connection credit must advance beyond the initial limits.
	exchange(t, ctx, from, to, bytes.Repeat(prefix, 220))
}

func TestReliableResetMissingPeerParameter(t *testing.T) {
	ctx, _, from, to := newNativePair(t, &lquic.QUICConfig{EnableReliableStreamReset: true}, nil)
	if from.SupportsReliableStreamReset() || to.SupportsReliableStreamReset() {
		t.Fatal("unexpected bilateral support")
	}
	s, err := from.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if err = s.CancelWriteAt(17, 1); !errors.Is(err, lquic.ErrReliableResetUnavailable) {
		t.Fatal(err)
	}
	if err = s.CancelWrite(17); err != nil {
		t.Fatalf("ordinary reset failed after unavailable extension: %v", err)
	}
	rx, err := to.AcceptUniStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-rx.ReadAborted():
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if code, ok := rx.ResetCode(); !ok || code != 17 {
		t.Fatal(code, ok)
	}
}
