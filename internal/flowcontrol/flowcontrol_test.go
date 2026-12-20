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
