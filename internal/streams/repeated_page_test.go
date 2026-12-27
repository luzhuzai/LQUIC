package streams

import (
	"bytes"
	"io"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
)

func TestRepeatedPageLifetime(t *testing.T) {
	const chunk = packetbuf.Size - 63
	const end = 17*chunk + 11
	block := make([]byte, chunk)
	for i := range block {
		block[i] = byte(31*i + i/257)
	}
	for _, mode := range []string{"ordered", "different", "gap", "conflict", "reset", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			m := NewManager(Config{ReceiveMaxData: end, ReceiveMaxStreamData: end})
			s, _ := m.Open(0, true, false)
			want := bytes.Repeat(block, 17)
			want = append(want, block[:11]...)
			prefix := make([]byte, 207)
			for i := range 17 {
				if i == 16 && mode == "different" {
					want[16*chunk+17] ^= 1
				}
				data := bytes.Clone(want[i*chunk : (i+1)*chunk])
				if err := s.Receive(uint64(i*chunk), data, false); err != nil {
					t.Fatal(err)
				}
				clear(data)
				if i == 0 {
					if n, err := s.Read(prefix); n != len(prefix) || err != nil || !bytes.Equal(prefix, want[:n]) {
						t.Fatalf("prefix n=%d err=%v", n, err)
					}
				}
				if i < 16 && (s.tail != s.tail.next || int(s.tail.repeat) != i) {
					t.Fatal("expected one page at", i)
				}
			}
			if s.tail == s.tail.next || s.tail.next.next != s.tail || s.tail.repeat != 0 || m.BufferedBytes() != 17*chunk-uint64(len(prefix)) {
				t.Fatal("invalid physical page count or logical credit")
			}
			var expected error
			switch mode {
			case "cancel":
				if !s.CancelRead() || s.tail != nil || m.BufferedBytes() != 0 {
					t.Fatal("pages retained after cancel")
				}
				return
			case "reset":
				const reliable = 5*chunk + 17
				if err := s.ResetAt(end, 3, reliable); err != nil {
					t.Fatal(err)
				}
				want = want[:reliable]
				expected = ErrStreamReset
			case "gap":
				if err := s.Receive(end-3, want[end-3:], true); err != nil {
					t.Fatal(err)
				}
				if err := s.Receive(17*chunk, want[17*chunk:end-3], false); err != nil {
					t.Fatal(err)
				}
			default:
				if mode == "conflict" {
					const off = chunk*9 + 21
					if err := s.Receive(off, []byte{want[off] ^ 1}, false); err != ErrDataConflict {
						t.Fatalf("missed conflict: %v", err)
					}
				}
				if err := s.Receive(17*chunk, want[17*chunk:], true); err != nil {
					t.Fatal(err)
				}
			}
			got, err := io.ReadAll(s)
			if err != expected || !bytes.Equal(got, want[len(prefix):]) || m.BufferedBytes() != 0 || s.tail != nil {
				t.Fatalf("read %d bytes, err %v, outstanding %d", len(got), err, m.BufferedBytes())
			}
		})
	}
}

func TestRepeatedPageAccounting(t *testing.T) {
	const size = packetbuf.Size - 33
	const total = 3 * size
	data := bytes.Repeat([]byte{9}, size)
	for _, borrow := range []bool{false, true} {
		m := NewManager(Config{ReceiveMaxData: total, ReceiveMaxStreamData: total, MaxStreamBufferedBytes: 2 * size})
		s, _ := m.Open(0, true, false)
		dst := make([]byte, size)
		if borrow {
			s.WaitInto(dst)
		}
		for i := range 2 {
			if err := s.Receive(uint64(size*i), data, false); err != nil {
				t.Fatal(err)
			}
		}
		if borrow && (s.tail == s.tail.next || !s.tail.next.borrowed || s.tail.next.repeat != 0) {
			t.Fatal("borrowed page must remain exclusive")
		}
		if err := s.Receive(2*size, data, false); err != ErrBufferLimit || m.BufferedBytes() != 2*size {
			t.Fatalf("logical credit bypass: %v", err)
		}
		if n, err := s.Read(dst); n != size || err != nil || !bytes.Equal(dst, data) {
			t.Fatal("first page", n, err)
		}
		clear(dst)
		last := bytes.Clone(data)
		last[87] ^= 1
		if err := s.Receive(2*size, last, true); err != nil {
			t.Fatal(err)
		}
		if s.tail == s.tail.next {
			t.Fatal("same first and last bytes hid a difference")
		}
		got, err := io.ReadAll(s)
		if err != nil || !bytes.Equal(got, append(data, last...)) || m.BufferedBytes() != 0 {
			t.Fatal("last two pages", len(got), err)
		}
	}
}

func TestRepeatedPageRealignment(t *testing.T) {
	const span = packetbuf.Size - 53
	frame := make([]byte, span)
	for i := range frame {
		frame[i] = byte(i*31 + i/19)
	}
	for _, off := range []int{1, 32, 73, span - packetbuf.Size*7/8} {
		for _, same := range []bool{true, false} {
			suffix := bytes.Clone(frame[off:])
			if !same {
				suffix[0] ^= 1
			}
			m := NewManager(Config{ReceiveMaxData: 1 << 20, ReceiveMaxStreamData: 1 << 20})
			s, _ := m.Open(0, true, false)
			if err := s.Receive(0, suffix, false); err != nil {
				t.Fatal(err)
			}
			if err := s.Receive(uint64(len(suffix)), frame, false); err != nil {
				t.Fatal(err)
			}
			if s.tail == s.tail.next || s.tail.next.repeat != 0 || s.tail.repeat != 0 || (int(s.tail.hi) == span) != same {
				t.Fatalf("off=%d same=%v: incorrect frame boundary", off, same)
			}
			if err := s.Receive(uint64(len(suffix)+span), frame, true); err != nil {
				t.Fatal(err)
			}
			if same && (s.tail.repeat != 1 || s.tail.next.next != s.tail) {
				t.Fatal("missed run after realignment")
			}
			want := append(suffix, bytes.Repeat(frame, 2)...)
			got, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(got, want) || m.BufferedBytes() != 0 {
				t.Fatalf("off=%d same=%v: read %d %v", off, same, len(got), err)
			}
		}
	}
}
