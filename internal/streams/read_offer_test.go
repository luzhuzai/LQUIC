package streams

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
)

func TestReadOfferBoundaries(t *testing.T) {
	for _, size := range []int{MinReadOffer - 1, MinReadOffer, 65535, 65536, 131072} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			data := make([]byte, size+257)
			for i := range data {
				data[i] = byte(i*31 + i/500)
			}
			total := uint64(len(data))
			m := NewManager(Config{ReceiveMaxData: total, ReceiveMaxStreamData: total})
			s, err := m.Open(0, true, false)
			if err != nil {
				t.Fatal(err)
			}
			buf := make([]byte, size, size+257)
			ready, _ := s.WaitInto(buf)
			select {
			case <-ready:
				t.Fatal("empty offer woke reader")
			default:
			}
			if size < MinReadOffer {
				if s.tail != nil {
					t.Fatal("small read offered storage")
				}
			} else if s.tail == nil || !s.tail.borrowed || cap(s.tail.data) != min(size, 65535) {
				t.Fatal("wrong offer size")
			}
			if err := s.Receive(0, data, true); err != nil {
				t.Fatal(err)
			}
			select {
			case <-ready:
			default:
				t.Fatal("missing wake")
			}
			if size >= MinReadOffer && !bytes.Equal(buf[:min(size, 65535)], data[:min(size, 65535)]) {
				t.Fatal("offered buffer did not receive data")
			}
			if m.BufferedBytes() != total || m.Consumed() != 0 || buf[:cap(buf)][size] != 0 {
				t.Fatal("billing or write outside offered range")
			}
			if n, err := s.Read(buf); n != size || err != nil || !bytes.Equal(buf, data[:size]) {
				t.Fatal("first read", n, err)
			}
			clear(buf[:cap(buf)])
			tail, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(tail, data[size:]) || m.BufferedBytes() != 0 || m.Consumed() != total {
				t.Fatal("tail after buffer reuse", err)
			}
		})
	}
}

func TestReadOfferSharedReaders(t *testing.T) {
	for _, mode := range []string{"read", "withdraw", "gap", "overlap", "reset", "cancel"} {
		t.Run(mode, func(t *testing.T) {
			const size = 25600
			m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size})
			s, err := m.Open(0, true, false)
			if err != nil {
				t.Fatal(err)
			}
			dst := make([]byte, 8192)
			s.WaitInto(dst)
			data := bytes.Repeat([]byte("0123456789"), size/10)
			if err := s.Receive(0, data[:16000], false); err != nil {
				t.Fatal(err)
			}
			var prefix [137]byte
			if n, err := s.Read(prefix[:]); n != len(prefix) || err != nil || !bytes.Equal(prefix[:], data[:n]) {
				t.Fatal("competing reader", n, err)
			}
			start, end := len(prefix), size
			var readErr error
			switch mode {
			case "read":
				if n, err := s.Read(dst); n != len(dst) || err != nil || !bytes.Equal(dst, data[start:start+n]) {
					t.Fatal("owner read after prefix was consumed", n, err)
				}
				start += len(dst)
			case "withdraw":
				tail := s.tail
				s.WithdrawRead(dst)
				if s.tail != tail || s.tail.next.borrowed {
					t.Fatal("withdrawing borrowed prefix replaced owned pages")
				}
			case "gap":
				if err := s.Receive(16010, data[16010:], true); err != nil {
					t.Fatal(err)
				}
				s.WithdrawRead(dst)
			case "overlap":
				if err := s.Receive(500, []byte("z"), false); err != ErrDataConflict {
					t.Fatal("conflicting overlap accepted", err)
				}
				s.WithdrawRead(dst)
			case "reset":
				end = 2000
				if err := s.ResetAt(size, 1, uint64(end)); err != nil {
					t.Fatal(err)
				}
				readErr = ErrStreamReset
				s.WithdrawRead(dst)
			case "cancel":
				if !s.CancelRead() || s.tail != nil || m.BufferedBytes() != 0 {
					t.Fatal("canceled reader retained bytes")
				}
				return
			}
			clear(dst)
			if err := s.Receive(16000, data[16000:], true); err != nil {
				t.Fatal(err)
			}
			got, err := io.ReadAll(s)
			if !errors.Is(err, readErr) || !bytes.Equal(got, data[start:end]) || m.BufferedBytes() != 0 || m.Consumed() != size {
				t.Fatal("lost data or credit after sharing offer", len(got), err)
			}
		})
	}
}

// A consumed out-of-order prefix leaves an empty index available for the
// next gap. It must not prevent the next packet reaching a waiting reader.
func TestReadOfferAfterDrainingGap(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 8192, ReceiveMaxStreamData: 8192})
	s, err := m.Open(0, true, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Receive(1, []byte("b"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.Receive(0, []byte("a"), false); err != nil {
		t.Fatal(err)
	}
	var prefix [2]byte
	if n, err := s.Read(prefix[:]); err != nil || n != 2 || string(prefix[:]) != "ab" {
		t.Fatal(n, err, prefix)
	}
	if s.buffer == nil || len(s.buffer) != 0 {
		t.Fatal("expected an empty sparse index")
	}
	dst := make([]byte, packetSize)
	var wait ReadWaitState
	if n, err, _ := ReadOrWait(s, dst, dst, 0, 0, &wait); n != 0 || err != ErrWouldBlock {
		t.Fatal(n, err)
	}
	payload := bytes.Repeat([]byte("p"), 1400)
	if err := s.Receive(2, payload, true); err != nil {
		t.Fatal(err)
	}
	select {
	case <-wait.Ready:
	default:
		t.Fatal("delivery waited for another packet")
	}
	if !bytes.Equal(dst[:len(payload)], payload) || m.Consumed() != 2 || m.BufferedBytes() != uint64(len(payload)) {
		t.Fatal("missed direct delivery or charged consumption early")
	}
	if n, err := s.Read(dst); n != len(payload) || err != nil || m.BufferedBytes() != 0 || !s.ReadEOF() {
		t.Fatal(n, err, m.BufferedBytes())
	}
}

func TestReadOfferPathSizeWithdrawJumbo(t *testing.T) {
	m := NewManager(Config{ReceiveMaxData: 8192, ReceiveMaxStreamData: 8192})
	s, err := m.Open(0, true, false)
	if err != nil {
		t.Fatal(err)
	}
	dst := make([]byte, packetSize)
	s.WaitInto(dst)
	want := bytes.Repeat([]byte("jumbo"), 810)
	if err := s.Receive(0, want, true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(dst, want[:len(dst)]) {
		t.Fatal("path-size reader did not receive the prefix")
	}
	s.WithdrawRead(dst)
	clear(dst)
	got, err := io.ReadAll(s)
	if err != nil || !bytes.Equal(got, want) || m.BufferedBytes() != 0 || m.Consumed() != uint64(len(want)) {
		t.Fatal("lost suffix or credit after withdrawal", len(got), err)
	}
}
