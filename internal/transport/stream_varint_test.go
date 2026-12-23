package transport

import (
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestReadVarIntBoundaries(t *testing.T) {
	s := deadlineStream(t)
	encoded := []byte{0x40, 1} // a non-minimal encoding is legal
	for _, v := range []uint64{0, 63, 64, 16383, 16384, wire.MaxVarInt} {
		encoded, _ = wire.AppendVarInt(encoded, v)
	}
	if err := s.inner.Receive(0, encoded, true); err != nil {
		t.Fatal(err)
	}
	for _, v := range []uint64{1, 0, 63, 64, 16383, 16384, wire.MaxVarInt} {
		if got, err := ReadVarInt(s); got != v || err != nil {
			t.Fatal(got, v, err)
		}
	}
	if _, err := ReadVarInt(s); err != io.EOF {
		t.Fatal(err)
	}
}

func TestReadVarIntFragmented(t *testing.T) {
	for _, truncated := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			s := deadlineStream(t)
			var got uint64
			var err error
			go func() { got, err = ReadVarInt(s) }()
			data := []byte{0x80, 1, 2, 3}
			if truncated {
				data = data[:3]
			}
			for i := range data {
				synctest.Wait()
				if e := s.inner.Receive(uint64(i), data[i:i+1], i == len(data)-1); e != nil {
					t.Fatal(e)
				}
			}
			synctest.Wait()
			if truncated {
				if err != io.ErrUnexpectedEOF {
					t.Fatal(got, err)
				}
			} else if got != 0x10203 || err != nil {
				t.Fatal(got, err)
			}
		})
	}
}

func TestReadVarIntPartialPrefix(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := deadlineStream(t)
		if err := s.inner.Receive(0, []byte{0x80, 1}, false); err != nil {
			t.Fatal(err)
		}
		var got uint64
		var err error
		go func() { got, err = ReadVarInt(s) }()
		synctest.Wait()
		if off := s.inner.ReceiveOffset(); off != 2 {
			t.Fatal(off)
		}
		// Continuations do not encode a second width.
		if e := s.inner.Receive(2, []byte{0xc0, 3, '!'}, true); e != nil {
			t.Fatal(e)
		}
		synctest.Wait()
		if got != 0x1c003 || err != nil {
			t.Fatal(got, err)
		}
		var buf [8]byte
		if n, err := s.Read(buf[:]); n != 1 || err != nil || buf[0] != '!' {
			t.Fatal(n, err, buf)
		}
	})
}

func TestReadVarIntDeadlineAndGap(t *testing.T) {
	s := deadlineStream(t)
	if err := s.inner.Receive(1, []byte{1, 2, 3, '!'}, true); err != nil {
		t.Fatal(err)
	}
	if err := s.inner.Receive(0, []byte{0x80}, false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadVarInt(s); !errors.Is(err, os.ErrDeadlineExceeded) || s.inner.ReceiveOffset() != 0 {
		t.Fatal(err, s.inner.ReceiveOffset())
	}
	if err := s.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadVarInt(s); got != 0x10203 || err != nil {
		t.Fatal(got, err)
	}
	var buf [8]byte
	if n, err := s.Read(buf[:]); n != 1 || err != nil || buf[0] != '!' {
		t.Fatal(n, err, buf)
	}
}
