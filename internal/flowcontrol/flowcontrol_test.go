package flowcontrol

import (
	"errors"
	"testing"
)

func TestReceiveFinalSizeHighWaterAndReclamation(t *testing.T) {
	r := NewReceiver(12, 10)
	if err := r.OnData(0, 3, 4); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(0, 0, 4); err != nil {
		t.Fatal(err)
	}
	if err := r.OnFinalSize(0, 6); !errors.Is(err, ErrFinalSize) {
		t.Fatal(err)
	}
	if err := r.CheckData(0, 9, true); err != nil || r.StreamUsed(0) != 7 {
		t.Fatal("noncommitting check changed total", err)
	}
	if err := r.OnFinalSize(0, 9); err != nil {
		t.Fatal(err)
	}
	if err := r.OnFinalSize(0, 9); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(0, 9, 1); !errors.Is(err, ErrFinalSize) {
		t.Fatal(err)
	}
	if err := r.OnFinalSize(4, 4); !errors.Is(err, ErrFlowControl) {
		t.Fatal(err)
	}
	r.Consume(0, 4)
	r.Consume(0, 3)
	r.Consume(0, 100)
	if r.Consumed() != 4 {
		t.Fatal(r.Consumed())
	}
	r.Consume(0, 9)
	r.ForgetStream(0)
	if _, _, used := r.Limits(); used != 9 || r.Consumed() != 9 {
		t.Fatal(used, r.Consumed())
	}
	if err := r.OnData(4, ^uint64(0), 1); !errors.Is(err, ErrOffset) {
		t.Fatal(err)
	}
}

func TestSenderZeroLimitsAndRepeatedBlocked(t *testing.T) {
	s := NewSender(0, 0)
	if _, _, c, d := s.NewlyBlocked(3); !c || !d {
		t.Fatal("missing initial zero credit notifications")
	}
	if _, _, c, d := s.NewlyBlocked(3); c || d {
		t.Fatal("duplicate notification")
	}
	s.UpdateMaxData(4)
	s.UpdateStreamLimit(3, 8)
	if err := s.OnSend(3, 4); err != nil {
		t.Fatal(err)
	}
	if err := s.OnSend(3, 2); err != nil {
		t.Fatal(err)
	}
	if err := s.OnSend(3, 5); !errors.Is(err, ErrFlowControl) {
		t.Fatal(err)
	}
	if limit, _, c, d := s.NewlyBlocked(3); !c || d || limit != 4 {
		t.Fatal(limit, c, d)
	}
	s.ForgetStream(3)
	if _, _, used := s.Limits(); used != 4 || s.Available(7) != 0 {
		t.Fatal(used)
	}
}

func TestSequentialReservation(t *testing.T) {
	s := NewSender(12, 8)
	for _, tc := range []struct{ id, off, size, want uint64 }{{0, 0, 7, 7}, {0, 7, 5, 1}, {0, 8, 2, 0}, {4, 0, 5, 4}, {8, 0, 1, 0}} {
		if n, e := s.Reserve(tc.id, tc.off, tc.size); n != tc.want || e != nil {
			t.Fatal(tc, n, e)
		}
	}
	if _, err := s.Reserve(0, 0, 1); !errors.Is(err, ErrOffset) {
		t.Fatal(err)
	}
	if _, _, used := s.Limits(); used != 12 {
		t.Fatal(used)
	}
	s.UpdateMaxData(13)
	if n, e := s.Reserve(4, 4, 6); n != 1 || e != nil {
		t.Fatal(n, e)
	}
}

func TestAdmitDataRejectsBeforeCommit(t *testing.T) {
	r := NewReceiver(9, 8)
	calls := 0
	budgetErr := errors.New("no space")
	reject := func() error { calls++; return budgetErr }
	if err := r.AdmitData(0, 9, true, reject); err != ErrFlowControl || calls != 0 {
		t.Fatal(err, calls)
	}
	if err := r.AdmitData(0, 7, true, reject); err != budgetErr || calls != 1 || r.StreamUsed(0) != 0 {
		t.Fatal(err, calls)
	}
	if err := r.OnData(0, 0, 8); err != nil {
		t.Fatal("rejected FIN still in effect", err)
	}
	if err := r.AdmitData(0, 7, true, reject); err != ErrFinalSize || calls != 1 {
		t.Fatal(err, calls)
	}
	if err := r.AdmitData(4, 2, false, reject); err != ErrFlowControl || calls != 1 {
		t.Fatal(err, calls)
	}
	if err := r.AdmitData(0, 8, true, func() error { calls++; return nil }); err != nil || calls != 2 {
		t.Fatal(err, calls)
	}
	if err := r.OnData(0, 8, 1); err != ErrFinalSize {
		t.Fatal(err)
	}
}

func TestReceiveCreditAcrossStreamSwitches(t *testing.T) {
	r := NewReceiver(32, 4)
	r.ExtendStream(0, 12)
	r.ExtendStream(4, 10)
	if err := r.OnFinalSize(8, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(0, 0, 9); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(4, 0, 10); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(8, 0, 1); err != ErrFinalSize {
		t.Fatal("empty FIN was lost", err)
	}
	if left, stream := r.Consume(0, 6); left != 26 || stream != 6 {
		t.Fatal(left, stream)
	}
	if left, stream := r.Consume(4, 7); left != 19 || stream != 3 {
		t.Fatal(left, stream)
	}
	if err := r.OnFinalSize(0, 11); err != nil {
		t.Fatal(err)
	}
	if left, stream := r.Consume(4, 10); left != 16 || stream != 0 {
		t.Fatal(left, stream)
	}
	if err := r.OnData(0, 11, 1); err != ErrFinalSize {
		t.Fatal("lost final size", err)
	}
	if left, stream := r.Consume(0, 11); left != 11 || stream != 1 {
		t.Fatal(left, stream)
	}
	// Retire the inline stream and another one, then force a switch.
	// No stale entry may be restored from the backing map.
	r.ForgetStream(0)
	r.ForgetStream(4)
	if err := r.OnData(12, 0, 1); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uint64{0, 4} {
		if r.StreamLimit(id) != 4 || r.StreamUsed(id) != 0 {
			t.Fatal("forgotten state reappeared", id)
		}
		if left, stream := r.Consume(id, 1); left != 11 || stream != 4 {
			t.Fatal(left, stream)
		}
	}
	if _, _, used := r.Limits(); used != 22 || r.Consumed() != 21 {
		t.Fatal(used, r.Consumed())
	}
}

func TestReceiveLimitAfterDefaultChange(t *testing.T) {
	r := NewReceiver(32, 0)
	r.ExtendStream(4, 10)
	r.ExtendStream(8, 8)
	r.Extend(64, 6)
	if r.StreamLimit(4) != 10 || r.StreamLimit(8) != 8 || r.StreamLimit(12) != 6 {
		t.Fatal("default update changed explicit limits")
	}
	r.ExtendStream(4, 9)
	if r.StreamLimit(4) != 10 {
		t.Fatal("lowered explicit limit")
	}
}

// Transport installs stream-specific credit even when the default is zero.
// Preserve the final size of an evicted stream, and never expose a stale
// offset after an extension, a rejection or retirement.
func TestReceiveStatePromotionAndRetirement(t *testing.T) {
	r := NewReceiver(200, 0)
	r.ExtendStream(0, 16)
	r.ExtendStream(4, 32)
	if err := r.OnFinalSize(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(4, 0, 8); err != nil {
		t.Fatal(err)
	}
	r.Consume(4, 4)
	if err := r.OnData(4, 8, 8); err != nil {
		t.Fatal(err)
	}
	r.ExtendStream(4, 40)
	if err := r.OnData(0, 0, 1); err != ErrFinalSize {
		t.Fatal("evicted empty FIN", err)
	}
	if err := r.OnData(4, 16, 25); err != ErrFlowControl {
		t.Fatal(err)
	}
	if err := r.OnFinalSize(4, 40); err != nil {
		t.Fatal(err)
	}
	if conn, stream := r.Consume(4, 40); conn != 160 || stream != 0 {
		t.Fatal(conn, stream)
	}
	r.ForgetStream(4)
	r.ExtendStream(8, 32)
	if r.StreamUsed(4) != 0 || r.StreamLimit(4) != 0 || r.Consumed() != 40 {
		t.Fatal("retired stream resurrected")
	}
}
