package streams

import (
	"sync"
	"testing"
	"time"
)

func TestAfterAbort(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 1024, ReceiveMaxStreamData: 1024})
	s, err := m.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	fired := make(chan int, 4)
	cancel := s.AfterAbort(func() { fired <- 1 })
	s.AfterAbort(func() { fired <- 2 })
	cancel()
	cancel()
	if err = s.Receive(0, nil, true); err != nil {
		t.Fatal(err)
	}
	if s.callbacks == nil || s.callbacks.next != nil {
		t.Fatal("normal FIN changed callback list")
	}
	if err = s.StopSending(0); err != nil {
		t.Fatal(err)
	}
	if err = s.Reset(0, 0); err != nil {
		t.Fatal(err)
	}
	s.AfterAbort(func() { fired <- 3 })
	seen := map[int]bool{}
	for range 2 {
		select {
		case id := <-fired:
			if id == 1 || seen[id] {
				t.Fatal("unexpected callback", id)
			}
			seen[id] = true
		case <-time.After(time.Second):
			t.Fatal("missing callback")
		}
	}
	if s.callbacks != nil {
		t.Fatal("abort retained callbacks")
	}
}

func TestConcurrentBufferBudget(t *testing.T) {
	m := NewManager(Config{MaxBufferedBytes: 64})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 1000 {
				if m.reserveBuffer(13) {
					if n := m.BufferedBytes(); n > 64 || n < 13 {
						t.Errorf("buffered %d", n)
					}
					m.releaseBuffer(13)
				}
			}
		})
	}
	wg.Wait()
	if m.BufferedBytes() != 0 {
		t.Fatal("buffer credit leaked")
	}
}
