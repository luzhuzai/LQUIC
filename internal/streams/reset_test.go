package streams

import (
	"errors"
	"math/rand/v2"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/flowcontrol"
)

func testStream(t *testing.T, receive, send bool) (*Manager, *Stream) {
	t.Helper()
	m := NewManager(Config{ReceiveMaxData: 128, ReceiveMaxStreamData: 64, SendMaxData: 128, SendMaxStreamData: 64})
	s, err := m.Open(0, receive, send)
	if err != nil {
		t.Fatal(err)
	}
	return m, s
}

func TestResetAtPreservesPrefixAndChargesFinalSize(t *testing.T) {
	m, s := testStream(t, true, false)
	var highest uint64
	var final bool
	s.ObserveReceive(func(n uint64, end bool) { highest, final = n, end })
	if err := s.Receive(2, []byte("cdefgh"), false); err != nil {
		t.Fatal(err)
	}
	if highest != 8 || final {
		t.Fatal("invalid receive observer update", highest, final)
	}
	if err := s.ResetAt(10, 42, 5); err != nil {
		t.Fatal(err)
	}
	if highest != 10 || !final || s.Complete() {
		t.Fatal("unexpected final size or stream closure", highest, final)
	}
	if _, _, used := m.ReceiveUsage(); used != 10 || m.Consumed() != 5 || m.BufferedBytes() != 3 {
		t.Fatal("bad reset accounting", used, m.Consumed(), m.BufferedBytes())
	}
	select {
	case <-s.ReadAborted():
		t.Fatal("reset visible before delivering the prefix")
	default:
	}
	p := make([]byte, 12)
	if _, err := s.Read(p); !errors.Is(err, ErrWouldBlock) {
		t.Fatal(err)
	}
	if err := s.Receive(0, []byte("abcdefghij"), true); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(p); n != 5 || string(p[:n]) != "abcde" || err != nil {
		t.Fatal(n, string(p), err)
	}
	if _, err := s.Read(p); !errors.Is(err, ErrStreamReset) {
		t.Fatal(err)
	}
	if code, ok := s.ResetCode(); !ok || code != 42 {
		t.Fatal(code)
	}
	if !s.Complete() || m.Consumed() != 10 || m.BufferedBytes() != 0 {
		t.Fatal("stream should be complete", m.Consumed(), m.BufferedBytes())
	}
	select {
	case <-s.ReadAborted():
	default:
		t.Fatal("missing reset signal")
	}
	if err := s.Receive(10, []byte("x"), false); !errors.Is(err, ErrFinalSize) {
		t.Fatal(err)
	}
	if err := s.Receive(0, []byte("abcde"), true); !errors.Is(err, ErrFinalSize) {
		t.Fatal(err)
	}
}

func TestReorderedOrRepeatedReset(t *testing.T) {
	m, s := testStream(t, true, false)
	if err := s.ResetAt(65, 0, 2); !errors.Is(err, flowcontrol.ErrFlowControl) {
		t.Fatal(err)
	}
	for _, size := range []uint64{8, 3, 8, 3, 5} {
		if err := s.ResetAt(8, 17, size); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.ResetAt(7, 17, 3); !errors.Is(err, ErrFinalSize) {
		t.Fatal(err)
	}
	if err := s.Reset(8, 18); !errors.Is(err, ErrResetState) {
		t.Fatal(err)
	}
	if err := s.Receive(0, []byte("abcdefgh"), true); err != nil {
		t.Fatal(err)
	}
	if m.Consumed() != 5 || m.BufferedBytes() != 3 {
		t.Fatal(m.Consumed(), m.BufferedBytes())
	}
	if err := s.Reset(8, 17); err != nil {
		t.Fatal(err)
	}
	if err := s.ResetAt(8, 17, 8); err != nil {
		t.Fatal(err)
	}
	if !s.Complete() || m.Consumed() != 8 || m.BufferedBytes() != 0 {
		t.Fatal(m.Consumed(), m.BufferedBytes())
	}
}

func TestCancelReadReleasesCurrentAndFutureCredit(t *testing.T) {
	m, s := testStream(t, true, false)
	if err := s.Receive(2, []byte("abc"), false); err != nil {
		t.Fatal(err)
	}
	if !s.CancelRead() || m.Consumed() != 5 || m.BufferedBytes() != 0 || s.Complete() {
		t.Fatal("unexpected cancellation result")
	}
	if err := s.Receive(5, []byte("abc"), false); err != nil {
		t.Fatal(err)
	}
	if m.Consumed() != 8 || m.BufferedBytes() != 0 {
		t.Fatal(m.Consumed(), m.BufferedBytes())
	}
	if err := s.ResetAt(16, 12, 3); err != nil {
		t.Fatal(err)
	}
	if !s.Complete() || m.Consumed() != 16 || s.CancelRead() {
		t.Fatal(m.Consumed())
	}
}

func TestPrefixAndCurrentResetBothNeedACK(t *testing.T) {
	_, s := testStream(t, false, true)
	if _, _, err := s.Write([]byte("abcdefgh")); err != nil {
		t.Fatal(err)
	}
	if err := s.SetReliableSize(3); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	size := uint64(7)
	if n, f, ok, err := s.BeginReset(4, &size); n != 7 || f != 8 || !ok || err != nil {
		t.Fatal(n, f, ok, err)
	}
	select {
	case <-s.WriteAborted():
	default:
		t.Fatal("missing write interruption")
	}
	s.AckReset(7)
	if s.Complete() {
		t.Fatal("reset freed stream before prefix ACK")
	}
	size = 5
	if _, _, ok, err := s.BeginReset(4, &size); !ok || err != nil {
		t.Fatal(ok, err)
	}
	s.AckReset(7)
	s.AckData(4, 8, true)
	s.AckData(0, 4, false)
	if s.Complete() {
		t.Fatal("old reset ACK released new reset")
	}
	for _, v := range []uint64{1, 6, 9} {
		if _, _, _, err := s.BeginReset(4, &v); !errors.Is(err, ErrResetState) {
			t.Fatalf("size %d yielded %v", v, err)
		}
	}
	if _, _, _, err := s.BeginReset(3, &size); !errors.Is(err, ErrResetState) {
		t.Fatal(err)
	}
	s.AckReset(5)
	if !s.Complete() {
		t.Fatal("prefix and reset ACKs did not finish stream")
	}
}

func TestDeliveryGapTracking(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for run := 0; run < 200; run++ {
		_, s := testStream(t, false, true)
		s.Write(make([]byte, 64))
		s.CloseWrite()
		s.AckData(64, 64, true)
		for j, i := range rng.Perm(64) {
			s.AckData(uint64(i), uint64(i+1), false)
			s.AckData(uint64(i), uint64(i+1), false)
			if s.Complete() != (j == 63) {
				t.Fatalf("unexpected delivery status at %d of 64", j+1)
			}
		}
		if len(s.delivery.ranges) != 0 {
			t.Fatal("gap list retained after completion")
		}
	}
}

func TestFINWaitsForFullReservation(t *testing.T) {
	m := NewManager(Config{SendMaxData: 4, SendMaxStreamData: 3})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if off, n, e := s.WriteWithFIN([]byte("abcd"), true); off != 0 || n != 3 || e != nil || s.SendClosed() {
		t.Fatal(off, n, e)
	}
	if off, n, e := s.WriteWithFIN([]byte("d"), true); off != 3 || n != 0 || e != ErrWouldBlock || s.SendClosed() {
		t.Fatal(off, n, e)
	}
	m.UpdateSendLimits(4, 4)
	if off, n, e := s.WriteWithFIN([]byte("d"), true); off != 3 || n != 1 || e != nil || !s.SendClosed() {
		t.Fatal(off, n, e)
	}
	if _, _, err := s.Write(nil); err != ErrStreamClosed {
		t.Fatal(err)
	}
}

func TestRemoveCompleteReliablePrefix(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 16, ReceiveMaxStreamData: 16})
	st, err := m.Open(0, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.ResetAt(9, 0, 3); err != nil {
		t.Fatal(err)
	}
	if m.RemoveComplete(0, st) {
		t.Fatal("removed before the reliable prefix arrived")
	}
	if err := st.Receive(0, []byte("abc"), false); err != nil {
		t.Fatal(err)
	}
	if n, err := st.Read(make([]byte, 3)); n != 3 || err != nil {
		t.Fatal(n, err)
	}
	got, ok := RetireComplete(m, 0, st)
	if !ok || got != (FinalState{FinalSize: 9, Reset: true, ResetCode: 0}) {
		t.Fatal(got, ok)
	}
	if m.RemoveComplete(0, st) {
		t.Fatal("removed twice")
	}
}
