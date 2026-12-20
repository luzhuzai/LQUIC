package wire

import (
	"bytes"
	"errors"
	"reflect"
	"testing"
)

func TestFrameDecoderAllocations(t *testing.T) {
	var d FrameDecoder
	for name, packet := range map[string][]byte{
		"stream":     {0x0f, 4, 1, 3, 1, 2, 3},
		"ack":        {2, 9, 0, 0, 4},
		"ack_ecn":    {3, 9, 0, 1, 4, 0, 3, 4, 5, 6},
		"ack_stream": {2, 9, 0, 0, 4, 0x0a, 4, 1, 7},
	} {
		t.Run(name, func(t *testing.T) {
			allocs := testing.AllocsPerRun(100, func() {
				frames, err := d.Parse(packet)
				if err != nil || len(frames) == 0 {
					t.Fatal("parse", err)
				}
				d.Release()
			})
			if allocs != 0 {
				t.Fatalf("allocated %v objects per packet", allocs)
			}
		})
	}
}

func TestFrameDecoderMixedViews(t *testing.T) {
	// Use empty STREAM, repeated types, a long ACK, and more frames
	// than the embedded slice can hold in one packet.
	packet := []byte{0x0a, 4, 0, 3, 9, 0, 1, 4, 0, 3, 4, 5, 6, 1, 1, 1, 1, 1, 1, 0x0b, 8, 2, 17, 18, 2, 36, 0, 5, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1}
	var d FrameDecoder
	for i := 1; i <= len(packet); i++ {
		src := packet[:i]
		want, wantErr := ParseFrameViews(src, nil)
		got, err := d.Parse(src)
		if (err == nil) != (wantErr == nil) || (err != nil && err.Error() != wantErr.Error()) || len(got) != len(want) {
			t.Fatalf("prefix %d: got %v (%v), want %v (%v)", i, got, err, want, wantErr)
		}
		for j, f := range got {
			switch x := f.(type) {
			case *StreamFrame:
				f = *x
			case *AckFrame:
				f = *x
			}
			if !reflect.DeepEqual(f, want[j]) {
				t.Fatalf("prefix %d, frame %d: got %#v want %#v", i, j, f, want[j])
			}
		}
		d.Release()
		if d.stream.Data != nil || d.ack.Ranges != nil || d.ack.ECN != nil || d.frames != ([8]Frame{}) {
			t.Fatal("retained packet data after release")
		}
	}
	packet = []byte{0x0a, 0, 1, 5, 1}
	frames, err := d.Parse(packet)
	if err != nil {
		t.Fatal(err)
	}
	view := frames[0].(*StreamFrame).Data
	packet[3] = 42
	if len(view) != cap(view) || !bytes.Equal(view, []byte{42}) {
		t.Fatal("expected a bounded borrowed view")
	}
	d.Release()
}

func TestFrameDecoderBoundaryErrors(t *testing.T) {
	var d FrameDecoder
	for _, tc := range []struct {
		p    []byte
		want error
	}{
		{[]byte{0x40, 8, 0}, ErrMalformed},
		{[]byte{0x0a, 0, 5, 1, 2}, ErrTruncated},
		{[]byte{2, 2, 0, 0, 3}, ErrMalformed},
		{[]byte{3, 3, 0, 0, 1, 1, 2}, ErrTruncated},
		{[]byte{0x0a, 4, 1, 9, 2, 1, 0, 1, 0, 0, 0}, ErrMalformed},
	} {
		frames, err := d.Parse(tc.p)
		if frames != nil || !errors.Is(err, tc.want) {
			t.Fatalf("packet %x: got %v %v, want %v", tc.p, frames, err, tc.want)
		}
		d.Release()
	}
}
