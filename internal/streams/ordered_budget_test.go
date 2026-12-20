package streams

import (
	"fmt"
	"sync"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/flowcontrol"
)

func BenchmarkOrderedReceiveBudget(b *testing.B) {
	for _, size := range []int{1024, 1396, 4032} {
		for _, burst := range []int{1, 16} {
			b.Run(fmt.Sprintf("bytes%d/burst%d", size, burst), func(b *testing.B) {
				m := NewManager(Config{ReceiveMaxData: 1 << 56, ReceiveMaxStreamData: 1 << 56, MaxStreamBufferedBytes: 1 << 18, MaxBufferedBytes: 1 << 20})
				s, err := m.Open(0, true, false)
				if err != nil {
					b.Fatal(err)
				}
				data := make([]byte, size)
				dst := make([]byte, size*burst)
				var off uint64
				b.ReportAllocs()
				b.SetBytes(int64(size * burst))
				for b.Loop() {
					for i := 0; i < burst; i++ {
						if err := s.Receive(off, data, false); err != nil {
							b.Fatal(err)
						}
						off += uint64(size)
					}
					if n, err := s.Read(dst); n != len(dst) || err != nil {
						b.Fatal(n, err)
					}
				}
			})
		}
	}
}

// A peer flow-control error wins even when the local receive budget is full.
// Rejecting an otherwise valid FIN must not charge it or mark the stream final.
func TestOrderedReceiveBudgetAndFlowErrors(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		conn, stream, maxBytes, maxPer uint64
	}{
		{"connection", 5, 12, 3, 12},
		{"stream", 12, 5, 12, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := NewManager(Config{ReceiveMaxData: tc.conn, ReceiveMaxStreamData: tc.stream, MaxBufferedBytes: tc.maxBytes, MaxStreamBufferedBytes: tc.maxPer})
			s, err := m.Open(0, true, false)
			if err != nil {
				t.Fatal(err)
			}
			var calls int
			s.ObserveReceive(func(uint64, bool) { calls++ })
			if err := s.Receive(0, []byte("abc"), false); err != nil {
				t.Fatal(err)
			}
			for _, frame := range []struct {
				off  uint64
				body string
				want error
			}{
				{3, "def", flowcontrol.ErrFlowControl},
				{1, "Xcdef", flowcontrol.ErrFlowControl},
				{3, "d", ErrBufferLimit},
			} {
				if err := s.Receive(frame.off, []byte(frame.body), true); err != frame.want {
					t.Fatalf("got %v, want %v", err, frame.want)
				}
				if _, _, used := m.ReceiveUsage(); used != 3 || m.ReceiveStreamUsed(0) != 3 || m.BufferedBytes() != 3 || s.hasFinalSize || s.buffer != nil || calls != 2 {
					t.Fatal("rejected input changed stream, observer, or credit")
				}
			}
			var dst [3]byte
			if n, err := s.Read(dst[:]); err != nil || n != 3 || string(dst[:]) != "abc" {
				t.Fatal(n, err)
			}
			if err := s.Receive(3, []byte("de"), true); err != nil {
				t.Fatal(err)
			}
			if n, err := s.Read(dst[:]); err != nil || n != 2 || string(dst[:2]) != "de" {
				t.Fatal(n, err)
			}
			if !s.ReadEnded() || m.Consumed() != 5 || m.BufferedBytes() != 0 || calls != 3 {
				t.Fatal("failed FIN retry")
			}
		})
	}
}

// Independent readers share one receive budget and one connection limit.
func TestOrderedReceiveSharedBudget(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 64, ReceiveMaxStreamData: 4, MaxBufferedBytes: 16})
	var streams [16]*Stream
	var errs [16]error
	var wg sync.WaitGroup
	for i := range streams {
		s, err := m.Open(uint64(i*4), true, false)
		if err != nil {
			t.Fatal(err)
		}
		streams[i] = s
		wg.Go(func() { errs[i] = s.Receive(0, []byte("data"), true) })
	}
	wg.Wait()
	if _, _, used := m.ReceiveUsage(); used != 16 || m.BufferedBytes() != 16 {
		t.Fatal("incorrect concurrent accounting", used, m.BufferedBytes())
	}
	for i, s := range streams {
		if errs[i] == ErrBufferLimit {
			if s.hasFinalSize || m.ReceiveStreamUsed(s.ID()) != 0 {
				t.Fatal("charged rejected FIN")
			}
		} else if errs[i] != nil || !s.hasFinalSize || m.ReceiveStreamUsed(s.ID()) != 4 {
			t.Fatal("incorrect accepted stream", errs[i])
		}
		s.CancelRead()
	}
	if m.BufferedBytes() != 0 || m.Consumed() != 16 {
		t.Fatal("failed cancellation refund")
	}
}
