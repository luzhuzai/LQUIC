package streams

import (
	"bytes"
	"testing"
)

func TestSequentialResumesAfterDrainingSparseData(t *testing.T) {
	const chunk = 1397
	const size = 11 * chunk
	want := make([]byte, size)
	for i := range want {
		want[i] = byte(i*31 + i/500)
	}
	m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
	s, err := m.Open(0, true, false)
	if err != nil {
		t.Fatal(err)
	}
	receive := func(start, end int) {
		t.Helper()
		if err := s.Receive(uint64(start), want[start:end], end == size); err != nil {
			t.Fatal(err)
		}
	}
	read := func(start, end int) {
		t.Helper()
		got := make([]byte, end-start)
		if n, err := s.Read(got); err != nil || n != len(got) || !bytes.Equal(got, want[start:end]) {
			t.Fatalf("read [%d,%d) got %d, %v", start, end, n, err)
		}
	}
	for off := 0; off < 9*chunk; off += 3 * chunk {
		receive(off, off+chunk)
		if len(s.buffer) != 0 || s.tail == nil {
			t.Fatal("sequential arrival still using sparse reassembly")
		}
		receive(off+2*chunk, off+3*chunk)
		read(off, off+chunk)
		if s.buffer == nil || m.BufferedBytes() != chunk {
			t.Fatal("released index while data remained beyond a gap")
		}
		receive(off+chunk-1, off+2*chunk+1)
		read(off+chunk, off+3*chunk)
		if len(s.buffer) != 0 || s.tail != nil || m.BufferedBytes() != 0 || m.Consumed() != uint64(off+3*chunk) {
			t.Fatal("drained stream retained data or credit")
		}
	}
	receive(9*chunk, 10*chunk)
	read(9*chunk, 10*chunk)
	if s.buffer != nil {
		t.Fatal("steady sequential reads retained the old index")
	}
	receive(10*chunk, size)
	read(10*chunk, size)
}

// A single reordered pair at the start of a long download should not
// force all later packets through sparse indexing and overlap checks.
func BenchmarkReceiveAfterReordering(b *testing.B) {
	b.Run("ordered", func(b *testing.B) { benchmarkReordering(b, 16, false, false) })
	b.Run("once", func(b *testing.B) { benchmarkReordering(b, 16, true, false) })
	b.Run("repeated", func(b *testing.B) { benchmarkReordering(b, 16, true, true) })
	b.Run("everyPair", func(b *testing.B) { benchmarkReordering(b, 2, true, true) })
}

func benchmarkReordering(b *testing.B, burst int, reorder, repeat bool) {
	const chunk = 1397
	const size = 1344 * chunk
	data := make([]byte, chunk)
	buf := make([]byte, burst*chunk)
	b.SetBytes(size)
	b.ReportAllocs()
	for b.Loop() {
		m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
		s, err := m.Open(0, true, false)
		if err != nil {
			b.Fatal(err)
		}
		for off := 0; off < size; off += len(buf) {
			swap := reorder && (repeat || off == 0)
			for i := off; i < off+len(buf); i += chunk {
				offset := i
				if swap && i-off < 2*chunk {
					offset = off + chunk - (i - off)
				}
				if err := s.Receive(uint64(offset), data, offset+chunk == size); err != nil {
					b.Fatal(err)
				}
			}
			if n, err := s.Read(buf); err != nil || n != len(buf) {
				b.Fatal(n, err)
			}
		}
	}
}
