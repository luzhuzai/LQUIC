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

func TestReadOrWaitVarIntAcrossPages(t *testing.T) {
	const start = inlinePayload - 1
	m := NewManager(Config{ReceiveMaxData: 8192, ReceiveMaxStreamData: 8192})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	padding := make([]byte, start)
	if err := s.Receive(0, padding, false); err != nil {
		t.Fatal(err)
	}
	if err := s.Receive(start, []byte{0x80, 0, 0, 1, '!'}, true); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(padding); err != nil || n != start {
		t.Fatal(n, err)
	}
	if s.tail == nil || s.tail == s.tail.next {
		t.Fatal("expected two pages")
	}
	var buf [8]byte
	wait := ReadWaitState{VarInt: true}
	// Honor the encoded width even when a shorter encoding is possible.
	n, err, advance := ReadOrWait(s, buf[:], nil, 0, 0, &wait)
	if n != 4 || err != nil || advance || string(buf[:n]) != "\x80\x00\x00\x01" || m.Consumed() != start+4 {
		t.Fatal(n, err, advance, buf, m.Consumed())
	}
	if n, err := s.Read(buf[:]); err != nil || n != 1 || buf[0] != '!' {
		t.Fatal(n, err, buf)
	}
}

func TestReadOrWaitVarIntPacketOffset(t *testing.T) {
	const start, size = 17, 1410
	m := NewManager(Config{ReceiveMaxData: 8192, ReceiveMaxStreamData: 8192})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	var buf [8]byte
	wait := ReadWaitState{VarInt: true}
	if _, err, _ := ReadOrWait(s, buf[:], nil, 0, 0, &wait); err != ErrWouldBlock {
		t.Fatal(err)
	}
	scratch := make([]byte, packetSize)
	data := scratch[start : start+size]
	copy(data, []byte{0xc0, 0, 0, 0, 0, 0, 0, 1, '!'})
	if err := s.ReceivePacket(0, data, true, &scratch, start); err != nil {
		t.Fatal(err)
	}
	if s.tail == nil || !s.tail.packet {
		t.Fatal("expected a packet page")
	}
	select {
	case <-wait.Ready:
	default:
		t.Fatal("missed packet")
	}
	n, err, _ := ReadOrWait(s, buf[:], nil, 0, 0, &wait)
	if n != 8 || err != nil || buf[0] != 0xc0 || buf[7] != 1 || m.Consumed() != 8 {
		t.Fatal(n, err, buf, m.Consumed())
	}
	select {
	case <-wait.Ready:
	default:
		t.Fatal("unread payload did not wake the next reader")
	}
	scratch = scratch[:size]
	if n, err := s.Read(scratch); err != nil || n != size-8 || scratch[0] != '!' {
		t.Fatal(n, err)
	}
}

func TestReadAbortSignal(t *testing.T) {
	for _, subscribe := range []bool{false, true} {
		m := NewManager(Config{ReceiveMaxData: 8, ReceiveMaxStreamData: 8})
		s, err := m.Open(0, true, false)
		if err != nil {
			t.Fatal(err)
		}
		if ReadAbortSignal(s, false) != nil {
			t.Fatal("poll created a subscription")
		}
		if subscribe && ReadAbortSignal(s, true) != s.ReadAborted() {
			t.Fatal("subscribers saw different signals")
		}
		s.CancelRead()
		select {
		case <-ReadAbortSignal(s, false):
		default:
			t.Fatal("poll missed cancellation")
		}
	}
}
