package streams

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestSequentialArrivalAndReadBoundaries(t *testing.T) {
	const page = 4096
	want := make([]byte, 17*page+17)
	for i := range want {
		want[i] = byte(i*31 + i/500)
	}
	size := uint64(len(want))
	m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
	s, _ := m.Open(0, true, false)
	var got []byte
	for off := 0; off < len(want); {
		end := min(len(want), off+3*page+1)
		part := bytes.Clone(want[off:end])
		if err := s.Receive(uint64(off), part, end == len(want)); err != nil {
			t.Fatal(err)
		}
		clear(part)
		if s.buffer != nil || s.tail == nil {
			t.Fatal("ordered stream allocated a sparse index or lost data")
		}
		for _, count := range []int{1, page, page + 3} {
			p := make([]byte, count)
			n, err := s.Read(p)
			if err != nil || n != min(count, end-len(got)) {
				t.Fatalf("received %d at %d, read %d of %d: %v", end, len(got), n, count, err)
			}
			got = append(got, p[:n]...)
		}
		off = end
	}
	tail, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(append(got, tail...), want) || s.tail != nil || s.buffer != nil ||
		m.BufferedBytes() != 0 || m.Consumed() != size {
		t.Fatal("incorrect stream content, page reclamation or accounting", err)
	}
}

func TestSequentialTransitionAfterPartialRead(t *testing.T) {
	const page = 4096
	const size = page * 5
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i * 29)
	}
	for _, mode := range []string{"gap", "overlap", "reset", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
			s, _ := m.Open(0, true, false)
			const sent, drained = 3*page + 37, page + 9
			if err := s.Receive(0, want[:sent], false); err != nil {
				t.Fatal(err)
			}
			var p [drained]byte
			if n, err := s.Read(p[:]); err != nil || n != drained || !bytes.Equal(p[:], want[:drained]) {
				t.Fatal("partial read", n, err)
			}
			end := size
			var readErr error
			switch mode {
			case "gap":
				if err := s.Receive(sent+1, want[sent+1:], true); err != nil {
					t.Fatal(err)
				}
				if err := s.Receive(sent, want[sent:sent+1], false); err != nil {
					t.Fatal(err)
				}
			case "overlap":
				data := bytes.Clone(want[page:])
				data[sent-page-1] ^= 1
				if err := s.Receive(page, data, true); err != ErrDataConflict || m.BufferedBytes() != sent-drained {
					t.Fatal("conflict changed data or credit", err)
				}
				if err := s.Receive(page, want[page:], true); err != nil {
					t.Fatal(err)
				}
			case "reset":
				end = 2*page + 5
				readErr = ErrStreamReset
				if err := s.ResetAt(size, 7, uint64(end)); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				if !s.CancelRead() || s.tail != nil || m.BufferedBytes() != 0 {
					t.Fatal("canceled stream retained pages")
				}
				return
			}
			if s.tail != nil || s.buffer == nil || m.BufferedBytes() != uint64(end-drained) {
				t.Fatal("wrong indexed byte count", m.BufferedBytes())
			}
			got, err := io.ReadAll(s)
			if !errors.Is(err, readErr) || !bytes.Equal(got, want[drained:end]) || m.BufferedBytes() != 0 || m.Consumed() != size {
				t.Fatal("incorrect tail, error or reclaimed credit", err)
			}
		})
	}
}

func TestWaitBroadcastOnTerminalReads(t *testing.T) {
	for _, mode := range []string{"fin", "reset", "cancel", "shutdown"} {
		t.Run(mode, func(t *testing.T) {
			m := NewManager(Config{ReceiveMaxData: 1, ReceiveMaxStreamData: 1})
			s, _ := m.Open(0, true, false)
			ready, _ := s.ReadWait()
			switch mode {
			case "fin":
				if err := s.Receive(0, nil, true); err != nil {
					t.Fatal(err)
				}
			case "reset":
				if err := s.Reset(0, 0); err != nil {
					t.Fatal(err)
				}
			case "cancel":
				s.CancelRead()
			case "shutdown":
				m.AbortReads()
			}
			if s.readDone != nil {
				t.Fatal("ordinary waiter allocated an extra completion channel")
			}
			late, _ := s.ReadWait()
			for _, ch := range []<-chan struct{}{ready, ready, late, s.ReadDone()} {
				select {
				case _, ok := <-ch:
					if ok {
						t.Fatal("terminal transition did not close the channel")
					}
				default:
					t.Fatal("missed terminal notification")
				}
			}
		})
	}
}

func TestSequentialMixedBlockSizes(t *testing.T) {
	const size = inlinePayload + 4096 + 20
	m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
	s, err := m.Open(0, true, false)
	if err != nil {
		t.Fatal(err)
	}
	want := bytes.Repeat([]byte("x"), size)
	for i, part := range []struct{ off, end int }{{0, inlinePayload}, {inlinePayload, inlinePayload + 4096}, {inlinePayload + 4096, size}} {
		if err := s.Receive(uint64(part.off), want[part.off:part.end], part.end == size); err != nil {
			t.Fatal(err)
		}
		if got, expect := len(s.tail.data), [...]int{inlinePayload, 4096, inlinePayload}[i]; got != expect {
			t.Fatalf("block %d: got %d bytes, want %d", i, got, expect)
		}
	}
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, want) || s.tail != nil || m.BufferedBytes() != 0 {
		t.Fatal("mixed blocks corrupted payload or retained credit", err)
	}
}
