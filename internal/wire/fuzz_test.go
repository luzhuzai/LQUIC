package wire

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func FuzzVarInt(f *testing.F) {
	// RFC 9000 Appendix A.1, non-minimal encodings and truncated input.
	for _, raw := range [][]byte{nil, {0}, {0x25}, {0x40, 0x25}, {0x7b, 0xbd}, {0x9d, 0x7f, 0x3e, 0x7d}, {0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c}, {0x80, 0}, bytes.Repeat([]byte{0xff}, 8)} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		v, n, err := ParseVarInt(raw)
		if len(raw) == 0 || len(raw) < 1<<(raw[0]>>6) {
			if !errors.Is(err, ErrTruncated) || n != 0 {
				t.Fatalf("truncated value returned %d, %d, %v", v, n, err)
			}
			return
		}
		if err != nil || n != 1<<(raw[0]>>6) || v > MaxVarInt {
			t.Fatalf("invalid value %d, %d, %v", v, n, err)
		}
		out, err := AppendVarInt([]byte{0x2a}, v)
		if err != nil || out[0] != 0x2a || len(out) != 1+VarIntLen(v) || len(out) > n+1 {
			t.Fatal(out, err)
		}
		if again, width, e := ParseVarInt(out[1:]); e != nil || again != v || width != len(out)-1 {
			t.Fatal(again, width, e)
		}
		if _, e := AppendVarInt(nil, v|1<<62); !errors.Is(e, ErrValueRange) {
			t.Fatal("accepted 63-bit value")
		}
	})
}

func FuzzHeader(f *testing.F) {
	for _, raw := range [][]byte{
		nil, {0x40}, {0x43, 1, 2, 3, 4, 5},
		{0xc0, 0, 0, 0, 1, 0, 0, 0, 2, 1, 2, 0xff},
		{0xd0, 0x6b, 0x33, 0x43, 0xcf, 0, 0, 1, 0x22, 0x40, 1, 0},
		{0xe1, 0, 0, 0, 1, 0, 0, 2, 1, 2},
		append([]byte{0xf0, 0, 0, 0, 1, 0, 0, 7}, make([]byte, 16)...),
		{0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x6b, 0x33, 0x43, 0xcf},
		{0xc0, 0, 0, 0, 1, 21}, {0xc0, 0, 0, 0, 1, 0, 0, 0xff},
	} {
		f.Add(raw, 0)
		f.Add(raw, 4)
	}
	f.Fuzz(func(t *testing.T, raw []byte, dcid int) {
		if len(raw) > 65535 {
			return
		}
		h, off, err := ParseHeader(raw, dcid)
		if err != nil {
			return
		}
		if off < 1 || off > h.PacketLen || h.PacketLen > len(raw) || len(h.DestConnID) > 20 || len(h.SrcConnID) > 20 {
			t.Fatalf("bad packet boundary %+v at %d", h, off)
		}
		if h.Form == ShortHeader {
			if off != dcid+1 || h.PacketLen != len(raw) {
				t.Fatal("wrong short header length")
			}
		} else if int(h.Length) != h.PacketLen-off {
			t.Fatal("invalid long header length")
		}
		// Header protection masks the original packet number width. Choose
		// one byte for re-encoding and compare only the invariant fields.
		h.PacketNumberLen = 1
		out, err := EncodeHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, raw[off:h.PacketLen]...)
		got, again, e := ParseHeader(out, dcid)
		if e != nil || got.PacketLen != len(out) || !bytes.Equal(out[again:], raw[off:h.PacketLen]) {
			t.Fatal(e, got.PacketLen)
		}
		h.PacketNumberLen, h.FirstByte, h.PacketLen = 0, got.FirstByte, got.PacketLen
		if !reflect.DeepEqual(got, h) {
			t.Fatalf("changed invariant fields: %+v -> %+v", h, got)
		}
	})
}

func FuzzFrames(f *testing.F) {
	for _, raw := range [][]byte{
		nil, {1, 0, 0, 0, 1}, {0x40, 1}, {2, 5, 1, 1, 1, 0, 2}, {3, 7, 0, 0, 2, 4, 1, 2},
		{2, 0, 0, 1, 0, 0, 0}, {6, 0, 3, 'a', 'b', 'c'}, {7, 0}, {0x0f, 1, 0, 2, 'a', 'b', 1},
		{0x24, 2, 3, 2, 1}, {0x30, 1, 'a'}, {0x31, 1, 'a', 1}, {0x1d, 4, 1, 'x'},
		{0x3e, 1, 2, 0, 0, 1}, {0x7e, 0x75, 1, 2}, {0x1c, 2, 0, 1, 0xff},
		append([]byte{0x18, 2, 1, 1, 0xee}, make([]byte, 16)...),
		append([]byte{0x12}, bytes.Repeat([]byte{0xff}, 8)...),
	} {
		f.Add(raw)
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 65527 {
			return
		}
		frames, err := ParseFrames(raw)
		if err != nil {
			return
		}
		var out []byte
		for _, frame := range frames {
			prev := len(out)
			out, err = frame.AppendTo(out)
			if err != nil || len(out) <= prev || len(out) > len(raw) {
				t.Fatalf("bad canonical frame %T: %v", frame, err)
			}
			typ, n, e := ParseVarInt(out[prev:])
			if e != nil || typ != frame.FrameType() || n != VarIntLen(typ) {
				t.Fatal("invalid frame type")
			}
		}
		again, e := ParseFrames(out)
		if e != nil || !reflect.DeepEqual(frames, again) {
			t.Fatalf("canonicalization changed frame semantics: %v", e)
		}
	})
}

func TestEncoderBoundaries(t *testing.T) {
	ack := AckFrame{LargestAcked: 3, Ranges: []AckRange{{Smallest: 3, Largest: 3}, {Smallest: ^uint64(0), Largest: ^uint64(0)}}}
	if _, err := ack.AppendTo(nil); err == nil {
		t.Fatal("ACK range overflow")
	}
	h := Header{Form: LongHeader, Version: Version1, Type: PacketInitial, PacketNumberLen: 3, Length: 2}
	if _, err := EncodeHeader(h); err == nil {
		t.Fatal("length shorter than packet number")
	}
	// RFC 9000 §17.2.5.1 compares Retry SCID with the original Initial DCID.
	orig, client := []byte("original"), []byte("clientid")
	if _, err := EncodeRetry(Version1, client, orig, []byte{1}, orig); err == nil {
		t.Fatal("repeated original destination CID")
	}
	if _, err := EncodeRetry(Version1, client, client, []byte{1}, orig); err != nil {
		t.Fatal(err)
	}
}
