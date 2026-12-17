package streams

import (
	"sync"
	"testing"
	"time"
)

func TestReadWaitPreservesPendingData(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 8, ReceiveMaxStreamData: 8})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	var b [1]byte
	if _, err := s.Read(b[:]); err != ErrWouldBlock {
		t.Fatal(err)
	}
	// The deadline and both frames arrive between Read and the first wait.
	at := time.Now().Add(time.Hour)
	s.SetDeadlines(&at, nil)
	if err := s.Receive(1, []byte("b"), true); err != nil {
		t.Fatal(err)
	}
	if err := s.Receive(0, []byte("a"), false); err != nil {
		t.Fatal(err)
	}
	if s.readable != nil || s.readDone != nil || s.ReadEnded() {
		t.Fatal("unread bytes created a wait channel or ended the read")
	}
	ready, deadline := s.ReadWait()
	if at != deadline || ready != s.Readable() {
		t.Fatal("inconsistent wait snapshot")
	}
	select {
	case <-ready:
	default:
		t.Fatal("missed data before first wait")
	}
	zero := time.Time{}
	s.SetDeadlines(&zero, nil)
	select {
	case _, ok := <-ready:
		if ok {
			t.Fatal("old wait is still open")
		}
	default:
		t.Fatal("deadline change missed a waiter")
	}
	ready, deadline = s.ReadWait()
	if !deadline.IsZero() {
		t.Fatal("stale deadline")
	}
	for _, want := range []byte("ab") {
		select {
		case <-ready:
		default:
			t.Fatalf("missed buffered byte %q", want)
		}
		if n, err := s.Read(b[:]); err != nil || n != 1 || b[0] != want {
			t.Fatalf("read %d %v, byte %q", n, err, b[0])
		}
	}
	if !s.ReadEnded() || s.readDone != nil {
		t.Fatal("unexpected terminal state")
	}
	select {
	case <-s.ReadDone():
	default:
		t.Fatal("missed EOF before registration")
	}
}

func TestReadDoneConcurrentRegistration(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 8, ReceiveMaxStreamData: 8})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	var group sync.WaitGroup
	var done [16]<-chan struct{}
	for i := range done {
		group.Go(func() {
			<-start
			done[i] = s.ReadDone()
		})
	}
	close(start)
	if err := s.Receive(0, nil, true); err != nil {
		t.Fatal(err)
	}
	group.Wait()
	for _, ch := range done {
		if ch != s.ReadDone() {
			t.Fatal("different channels for one stream")
		}
		select {
		case <-ch:
		default:
			t.Fatal("missed FIN")
		}
	}
	if n, ok := s.ReceiveFinalSize(); !ok || n != 0 {
		t.Fatal("missing zero final size")
	}
}
