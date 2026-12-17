package wire

import (
	"bytes"
	"errors"
	"testing"
)

func TestRFC9221DatagramWireVectors(t *testing.T) {
	// RFC 9221 section 4. The low bit signals an explicit Length.
	for _, tc := range []struct {
		encoded, payload []byte
		length           bool
	}{
		{[]byte{0x30, 0x02, 'a', 'b', 0x01}, []byte{0x02, 'a', 'b', 0x01}, false},
		{[]byte{0x31, 0x02, 'a', 'b'}, []byte{'a', 'b'}, true},
		{[]byte{0x30}, nil, false},
		{[]byte{0x31, 0}, nil, true},
	} {
		frames, err := ParseFrames(tc.encoded)
		if err != nil || len(frames) != 1 {
			t.Fatal(err, frames)
		}
		d, ok := frames[0].(DatagramFrame)
		if !ok || !bytes.Equal(d.Data, tc.payload) || d.Length != tc.length {
			t.Fatalf("decoded %#v", frames)
		}
		raw, err := (DatagramFrame{Length: tc.length, Data: tc.payload}).AppendTo(nil)
		if err != nil || !bytes.Equal(raw, tc.encoded) {
			t.Fatalf("encoded %x, want %x", raw, tc.encoded)
		}
	}
	frames, err := ParseFrames([]byte{0x31, 1, 'a', 1})
	if err != nil || len(frames) != 2 || frames[1].FrameType() != 1 {
		t.Fatal("DATAGRAM swallowed following PING")
	}
	if _, err := ParseFrames([]byte{0x31, 2, 'a'}); !errors.Is(err, ErrTruncated) {
		t.Fatal(err)
	}
}

func TestResetStreamAtWireVector(t *testing.T) {
	raw := []byte{0x24, 0x02, 0x40, 0x40, 0x41, 0x00, 3}
	want := ResetStreamAtFrame{StreamID: 2, ErrorCode: 64, FinalSize: 256, ReliableSize: 3}
	got, err := ParseFrames(raw)
	if err != nil || len(got) != 1 || got[0] != want {
		t.Fatal(got, err)
	}
	if encoded, err := want.AppendTo(nil); err != nil || !bytes.Equal(encoded, raw) {
		t.Fatal(encoded, err)
	}
	if _, err := ParseFrames([]byte{0x24, 1, 2, 3, 4}); !errors.Is(err, ErrMalformed) {
		t.Fatal(err)
	}
	if _, err := ParseFrames(raw[:len(raw)-1]); !errors.Is(err, ErrTruncated) {
		t.Fatal(err)
	}
}
