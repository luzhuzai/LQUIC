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

func TestReadOrWaitArmsWithoutStaleWake(t *testing.T) {
	for _, size := range []int{1, MinReadOffer} {
		m := NewManager(Config{ReceiveMaxData: 4096, ReceiveMaxStreamData: 4096})
		s, _ := m.Open(0, true, false)
		buf := make([]byte, size)
		at := time.Now().Add(time.Hour)
		s.SetDeadlines(&at, nil)
		var wait ReadWaitState
		for off := uint64(0); off < 3; off++ {
			if n, err, advance := ReadOrWait(s, buf, buf, 0, 0, &wait); n != 0 || err != ErrWouldBlock || advance || wait.Deadline != at || wait.Ready == nil {
				t.Fatalf("wait %d size %d: %d %v %v %v", off, size, n, err, advance, wait)
			}
			select {
			case <-wait.Ready:
				t.Fatal("stale wake after a consumed arrival")
			default:
			}
			if err := s.Receive(off, []byte{byte(off + 1)}, false); err != nil {
				t.Fatal(err)
			}
			if size >= MinReadOffer && buf[0] != byte(off+1) {
				t.Fatal("missed direct delivery")
			}
			// Read before taking the wake to model a competing reader.
			if n, err, _ := ReadOrWait(s, buf, buf, 0, 0, &wait); n != 1 || err != nil || buf[0] != byte(off+1) {
				t.Fatal(n, err, buf[0])
			}
		}
		if m.BufferedBytes() != 0 || m.Consumed() != 3 || s.tail != nil {
			t.Fatal("unexpected receive credit or retained page")
		}
	}
}

func TestReadOrWaitPreservesGap(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 8, ReceiveMaxStreamData: 8})
	s, _ := m.Open(0, true, false)
	buf := make([]byte, MinReadOffer)
	var wait ReadWaitState
	if err := s.Receive(1, []byte("b"), true); err != nil {
		t.Fatal(err)
	}
	if _, err, _ := ReadOrWait(s, buf, buf, 0, 0, &wait); err != ErrWouldBlock || s.tail != nil {
		t.Fatal(err)
	}
	if err := s.Receive(0, []byte("a"), false); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wait.Ready:
	default:
		t.Fatal("missed gap fill")
	}
	if n, err, advance := ReadOrWait(s, buf, buf, 0, 0, &wait); n != 2 || err != nil || !advance || string(buf[:n]) != "ab" {
		t.Fatal(n, err, advance)
	}
}

func TestReadEOFDoesNotSubscribe(t *testing.T) {
	for _, how := range []string{"fin", "cancel", "reset", "shutdown"} {
		t.Run(how, func(t *testing.T) {
			m := NewManager(Config{ReceiveMaxData: 8, ReceiveMaxStreamData: 8})
			s, _ := m.Open(0, true, false)
			if s.ReadEOF() {
				t.Fatal("open stream")
			}
			switch how {
			case "fin":
				if err := s.Receive(0, []byte{1}, true); err != nil {
					t.Fatal(err)
				}
				if s.ReadEOF() {
					t.Fatal("unread data")
				}
				if _, err := s.Read(make([]byte, 1)); err != nil {
					t.Fatal(err)
				}
				if !s.ReadEOF() || s.readAborted != nil {
					t.Fatal("missing EOF or retained subscription")
				}
				return
			case "cancel":
				s.CancelRead()
			case "reset":
				if err := s.Reset(0, 1); err != nil {
					t.Fatal(err)
				}
			case "shutdown":
				m.AbortReads()
			}
			if s.ReadEOF() {
				t.Fatal("abort reported a normal EOF")
			}
		})
	}
}
