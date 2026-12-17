package streams

import (
	"bytes"
	"errors"
	"io"
	"math/rand/v2"
	"testing"
)

func TestReassemblySparseAlternatingBytes(t *testing.T) {
	const size = 32 * blockSize
	m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
	s, err := m.Open(2, true, false)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i*23 + 1)
	}
	for i := size - 1; i >= 1; i -= 2 {
		if err := s.Receive(uint64(i), want[i:i+1], i == size-1); err != nil {
			t.Fatal(err)
		}
	}
	if len(s.buffer) != size/blockSize || m.BufferedBytes() != size/2 {
		t.Fatal(len(s.buffer), m.BufferedBytes())
	}
	if _, err := s.Read(make([]byte, size)); !errors.Is(err, ErrWouldBlock) {
		t.Fatal(err)
	}
	// A conflicting byte late in the frame must abort all earlier gaps too.
	bad := bytes.Clone(want)
	bad[size-1] ^= 1
	if err := s.Receive(0, bad, true); !errors.Is(err, ErrDataConflict) {
		t.Fatal(err)
	}
	if m.BufferedBytes() != size/2 {
		t.Fatal("conflicting data retained")
	}
	if _, err := s.Read(make([]byte, size)); !errors.Is(err, ErrWouldBlock) {
		t.Fatal(err)
	}
	for i := size - 2; i >= 0; i -= 2 {
		if err := s.Receive(uint64(i), want[i:i+1], false); err != nil {
			t.Fatal(err)
		}
	}
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, want) || m.BufferedBytes() != 0 || len(s.buffer) != 0 || m.Consumed() != size {
		t.Fatal(len(got), err, m.BufferedBytes(), len(s.buffer), m.Consumed())
	}
}

func TestReassemblyRandomOverlapAndTruncation(t *testing.T) {
	rng := rand.New(rand.NewPCG(123, 7))
	const size = 5*blockSize + 57
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(rng.Uint32())
	}
	for trial := 0; trial < 40; trial++ {
		m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
		s, _ := m.Open(2, true, false)
		var got []byte
		present := make([]bool, size)
		limit := size
		for step := 0; step < 120; step++ {
			if step > 10 && step%11 == 0 {
				limit -= rng.IntN(min(limit, 700) + 1)
				if err := s.ResetAt(size, 19, uint64(limit)); err != nil {
					t.Fatal(err)
				}
			}
			a := rng.IntN(size)
			z := min(size, a+1+rng.IntN(700))
			if err := s.Receive(uint64(a), want[a:z], z == size); err != nil {
				t.Fatal(err)
			}
			for i := a; i < z; i++ {
				present[i] = true
			}
			dst := make([]byte, 1+rng.IntN(350))
			count := 0
			for off := len(got); off < limit && present[off] && count < len(dst); off++ {
				count++
			}
			n, err := s.Read(dst)
			if n != count || n > 0 && err != nil {
				t.Fatalf("trial %d step %d: read %d (%v), want %d", trial, step, n, err, count)
			}
			got = append(got, dst[:n]...)
			if !bytes.Equal(got, want[:len(got)]) {
				t.Fatal("wrong order")
			}
			var buffered uint64
			for i := len(got); i < limit; i++ {
				if present[i] {
					buffered++
				}
			}
			if m.BufferedBytes() != buffered {
				t.Fatalf("trial %d step %d: retained %d, want %d", trial, step, m.BufferedBytes(), buffered)
			}
		}
		if err := s.Receive(0, want, true); err != nil {
			t.Fatal(err)
		}
		tail, err := io.ReadAll(s)
		if !errors.Is(err, ErrStreamReset) || !bytes.Equal(append(got, tail...), want[:max(len(got), limit)]) || m.Consumed() != size || m.BufferedBytes() != 0 {
			t.Fatal(trial, err, m.Consumed(), m.BufferedBytes())
		}
	}
}

func TestReassemblyHugeGapAllocatesOneBlock(t *testing.T) {
	const size = 1<<62 - 1
	m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size, MaxBufferedBytes: 3, MaxStreamBufferedBytes: 3})
	s, _ := m.Open(2, true, false)
	if err := s.Receive(size-1, []byte("x"), true); err != nil {
		t.Fatal(err)
	}
	if len(s.buffer) != 1 || m.BufferedBytes() != 1 {
		t.Fatal(len(s.buffer), m.BufferedBytes())
	}
	if err := s.Receive(0, []byte("abc"), false); !errors.Is(err, ErrBufferLimit) {
		t.Fatal(err)
	}
	if len(s.buffer) != 1 || m.BufferedBytes() != 1 {
		t.Fatal("buffer changed on rejection")
	}
	if err := s.ResetAt(size, 3, 2); err != nil {
		t.Fatal(err)
	}
	if len(s.buffer) != 0 || m.BufferedBytes() != 0 {
		t.Fatal("tail survived truncation")
	}
	if err := s.Receive(0, []byte("abc"), false); err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(s)
	if !errors.Is(err, ErrStreamReset) || string(data) != "ab" || m.Consumed() != size {
		t.Fatal(data, err, m.Consumed())
	}
}
