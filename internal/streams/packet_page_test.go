package streams

import (
	"bytes"
	"io"
	"testing"
)

func TestPacketPageLifecycle(t *testing.T) {
	const start, n = 7, 1410
	for _, mode := range []string{"read", "gap", "overlap", "reset", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			m := NewManager(Config{ReceiveMaxStreamData: 8192, ReceiveMaxData: 8192})
			s, _ := m.Open(0, true, false)
			scratch := make([]byte, 0, packetSize)
			want := make([]byte, 2*n+2)
			for i := range want {
				want[i] = byte(i*31 + i/300)
			}
			for off := 0; off < 2*n; off += n {
				data := scratch[start : start+n]
				copy(data, want[off:off+n])
				if err := s.ReceivePacket(uint64(off), data, false, &scratch, start); err != nil {
					t.Fatal(err)
				}
				if len(scratch) != 0 || cap(scratch) != packetSize || !s.tail.packet || &s.tail.data[s.tail.lo] != &data[0] || &scratch[:packetSize][start] == &data[0] {
					t.Fatal("packet was not handed off exclusively")
				}
				clear(scratch[:packetSize])
			}
			var prefix [11]byte
			if k, err := s.Read(prefix[:]); k != len(prefix) || err != nil || !bytes.Equal(prefix[:], want[:k]) {
				t.Fatal(k, err)
			}
			end := len(want)
			var expected error
			switch mode {
			case "cancel":
				if !s.CancelRead() || s.tail != nil || m.BufferedBytes() != 0 {
					t.Fatal("retained pages on cancellation")
				}
				return
			case "reset":
				end = n + 17
				if err := s.ResetAt(uint64(len(want)), 1, uint64(end)); err != nil {
					t.Fatal(err)
				}
				expected = ErrStreamReset
			case "gap":
				if err := s.Receive(2*n+1, want[2*n+1:], true); err != nil {
					t.Fatal(err)
				}
				if err := s.Receive(2*n, want[2*n:2*n+1], false); err != nil {
					t.Fatal(err)
				}
			default:
				if mode == "overlap" {
					if err := s.Receive(n, []byte{want[n] ^ 1}, false); err != ErrDataConflict {
						t.Fatal(err)
					}
				}
				if err := s.Receive(2*n, want[2*n:], true); err != nil {
					t.Fatal(err)
				}
			}
			got, err := io.ReadAll(s)
			if err != expected || !bytes.Equal(got, want[len(prefix):end]) || s.tail != nil || m.BufferedBytes() != 0 {
				t.Fatal("read, accounting or page reclamation", len(got), err)
			}
		})
	}
}

func TestPacketPageFallback(t *testing.T) {
	for _, mode := range []string{"short", "outside", "wrong offset", "large", "gap", "limit", "reader", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			limit := uint64(8192)
			if mode == "limit" {
				limit = 128
			}
			m := NewManager(Config{ReceiveMaxStreamData: 8192, ReceiveMaxData: 8192, MaxStreamBufferedBytes: limit})
			s, _ := m.Open(0, true, false)
			buf := make([]byte, packetSize)
			if mode == "large" {
				buf = make([]byte, 4096)
			}
			scratch := buf[:0]
			data := buf[6:1410]
			start := 6
			var off uint64
			dst := make([]byte, MinReadOffer)
			switch mode {
			case "short":
				data = data[:512]
			case "wrong offset":
				start = 40
			case "outside":
				data = bytes.Clone(data)
			case "gap":
				off = 1
			case "reader":
				s.WaitInto(dst)
			case "canceled":
				s.CancelRead()
			}
			want := bytes.Repeat([]byte{42}, len(data))
			copy(data, want)
			err := s.ReceivePacket(off, data, true, &scratch, start)
			if &scratch[:1][0] != &buf[0] || (s.tail != nil && s.tail.packet) {
				t.Fatal("unexpected handoff")
			}
			clear(data)
			if mode == "limit" {
				if err != ErrBufferLimit || m.BufferedBytes() != 0 {
					t.Fatal(err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if mode == "canceled" {
				if m.BufferedBytes() != 0 {
					t.Fatal("retained canceled packet")
				}
				return
			}
			if mode == "gap" {
				if err := s.Receive(0, []byte{0}, false); err != nil {
					t.Fatal(err)
				}
				want = append([]byte{0}, want...)
			}
			if mode == "reader" && (!s.tail.borrowed || !bytes.Equal(dst[:len(want)], want)) {
				t.Fatal("bypassed reader")
			}
			n, err := s.Read(dst)
			if err != nil || !bytes.Equal(dst[:n], want) {
				t.Fatal(n, err)
			}
		})
	}
}

func TestPacketPagePacksShortTails(t *testing.T) {
	const n = 1408
	m := NewManager(Config{ReceiveMaxStreamData: 65536, ReceiveMaxData: 65536})
	s, _ := m.Open(0, true, false)
	scratch := make([]byte, 0, packetSize)
	var want []byte
	for i := 0; i < 16; i++ {
		data := scratch[6 : 6+n]
		for j := range data {
			data[j] = byte(i)
		}
		off := len(want)
		want = append(want, data...)
		if err := s.ReceivePacket(uint64(off), data, false, &scratch, 6); err != nil {
			t.Fatal(err)
		}
		tail := bytes.Repeat([]byte{17}, packetSize-6-n+1)
		if err := s.Receive(uint64(len(want)), tail, i == 15); err != nil {
			t.Fatal(err)
		}
		want = append(want, tail...)
	}
	pages := 1
	for p := s.tail.next; p != s.tail; p = p.next {
		pages++
	}
	if pages > 1+len(want)/inlinePayload {
		t.Fatalf("excessive pages %d for %d bytes", pages, len(want))
	}
	if got, err := io.ReadAll(s); err != nil || !bytes.Equal(got, want) {
		t.Fatalf("read %d bytes: %v", len(got), err)
	}
}

func BenchmarkPacketPages(b *testing.B) {
	const n = 1410
	for _, mode := range []string{"copy", "handoff"} {
		b.Run(mode, func(b *testing.B) {
			var s Stream
			scratch := make([]byte, 0, packetSize)
			dst := make([]byte, 16*n)
			b.ReportAllocs()
			b.SetBytes(int64(len(dst)))
			for b.Loop() {
				for j := 0; j < 16; j++ {
					data := scratch[6 : 6+n]
					if mode == "copy" || !s.takePacket(data, &scratch, 6) {
						s.appendSequential(data)
					}
				}
				if s.readSequential(dst) != len(dst) {
					b.Fatal("short read")
				}
			}
		})
	}
}
