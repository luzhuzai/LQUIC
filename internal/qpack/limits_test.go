package qpack

import (
	"bytes"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/net/http2/hpack"
)

// Feed exactly the two prefix bytes and ensure no payload credit was
// released while the decoder waited for a missing insertion.
func TestBlockedSectionRetainsFlowControl(t *testing.T) {
	for _, stop := range []string{"timeout", "cancel", "shutdown", "insert"} {
		t.Run(stop, func(t *testing.T) {
			timeout := time.Second * 10
			if stop == "timeout" {
				timeout = 20 * time.Millisecond
			}
			var feedback bytes.Buffer
			d := NewDecoderWithLimits(&feedback, 128, 1, 1024, timeout)
			defer d.Close()
			src := bytes.NewReader(vector("0280 10 ab"))
			result := make(chan error, 1)
			go func() {
				_, err := d.DecodeFrom(4, src, 3, nil)
				result <- err
			}()
			wantBytes := 2
			switch stop {
			case "cancel", "shutdown", "insert":
				deadline := time.Now().Add(3 * time.Second)
				for {
					d.mu.Lock()
					_, waiting := d.blocked[4]
					d.mu.Unlock()
					if waiting {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("decoder did not block")
					}
					time.Sleep(time.Millisecond)
				}
				if src.Len() != 2 {
					t.Fatal("payload was read before the required insertion")
				}
				switch stop {
				case "cancel":
					if err := d.Cancel(4); err != nil {
						t.Fatal(err)
					}
				case "shutdown":
					d.Close()
				case "insert":
					wantBytes = 1
					feedEncoder(t, d, vector("3f61 41 78 01 79"))
				}
			}
			select {
			case err := <-result:
				if stop == "timeout" && !errors.Is(err, ErrBlockedTimeout) ||
					stop == "insert" && err != nil ||
					stop != "insert" && !errors.Is(err, ErrCanceled) {
					t.Fatal(err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("blocked stream not released")
			}
			if src.Len() != wantBytes || len(d.blocked) != 0 || len(d.active) != 0 {
				t.Fatalf("remaining=%d, blocked=%d, active=%d", src.Len(), len(d.blocked), len(d.active))
			}
			if stop == "cancel" && !bytes.Equal(feedback.Bytes(), []byte{0x44}) {
				t.Fatalf("expected cancellation alone, got %x", feedback.Bytes())
			}
		})
	}
}

func TestDecodeFrameBoundariesAndResourceErrors(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input []byte
		size  uint64
		want  error
	}{
		{"missing FIN data", vector("00"), 2, ErrTruncatedFrame},
		{"missing prefix byte inside frame", vector("00ff"), 1, io.ErrUnexpectedEOF},
		{"partial literal", vector("0000 21 78 02 61"), 7, ErrTruncatedFrame},
		{"partial literal inside frame", vector("0000 21 78 02 61 62"), 6, io.ErrUnexpectedEOF},
		{"oversized integer", vector("ff ffff ffff ffff ffff 7f 00"), 11, ErrValueTooLarge},
		{"oversized literal", appendInt(vector("0000 21 78"), 0, 7, MaxFieldSectionSize+1), 8, ErrValueTooLarge},
		{"oversized frame", nil, 1<<62 - 1, ErrFieldSectionSize},
		{"invalid index", vector("0000 80"), 3, errIndex},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := NewDecoder(128, 0, io.Discard)
			r := bytes.NewReader(tt.input)
			_, err := d.DecodeFrom(0, iotest.OneByteReader(r), tt.size, nil)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
			if uint64(len(tt.input)-r.Len()) > tt.size {
				t.Fatal("decoder consumed the next frame")
			}
		})
	}
}

func TestFieldSectionBudgetAfterDecompression(t *testing.T) {
	for _, tc := range []struct {
		name  string
		block []byte
		limit uint64
	}{
		{"static", vector("0000 d1 d1"), 84},
		{"indexed name", vector("0000 51 01 61"), 38},
		{"dynamic", vector("0200 80 80"), 68},
		{"dynamic name literal", vector("0200 40 01 79"), 34},
		{"literal", vector("0000 21 78 01 79"), 34},
		{"huffman", appendString(vector("0000 21 78"), 0, 7, strings.Repeat("e", 128)), 161},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range []uint64{tc.limit, tc.limit - 1} {
				d := NewDecoderWithLimits(io.Discard, 128, 1, n, time.Second)
				feedEncoder(t, d, vector("3f61 41 78 01 79"))
				_, err := d.Decode(0, tc.block, nil)
				if n == tc.limit && err != nil || n < tc.limit && !errors.Is(err, ErrFieldSectionSize) {
					t.Fatalf("limit=%d, err=%v", n, err)
				}
			}
		})
	}
	// An encoder may choose Huffman even where it costs more than raw data.
	value := strings.Repeat("\xff", 10000)
	block := appendInt(vector("0000 21 78"), 0x80, 7, hpack.HuffmanEncodeLength(value))
	block = hpack.AppendHuffmanString(block, value)
	d := NewDecoderWithLimits(io.Discard, 0, 0, uint64(33+len(value)), time.Second)
	got, err := d.Decode(0, block, nil)
	if err != nil || len(got) != 1 || got[0].Value != value {
		t.Fatalf("valid Huffman representation rejected: %v", err)
	}
}

func TestLocalEncoderLimitsAndSensitiveFields(t *testing.T) {
	var updates, feedback bytes.Buffer
	e := NewEncoderWithLimits(&updates, 64, 1, 1024, []string{"X-My-Secret"})
	if err := e.Configure(4096, 32); err != nil {
		t.Fatal(err)
	}
	d := NewDecoder(4096, 32, &feedback)
	if e.maxEntries != 128 || e.maxBlocked != 1 || e.table.capacity != 64 {
		t.Fatal("local budget changed the peer's modulo range")
	}
	fields := []HeaderField{
		{Name: ":path", Value: "/get?a=1"},
		{Name: "authorization", Value: "secret"},
		{Name: "cookie", Value: "id=secret"},
		{Name: "set-cookie", Value: "id=secret"},
		{Name: "x-api-key", Value: "secret"},
		{Name: "x-my-secret", Value: "secret"},
		{Name: "referer", Value: "https://test/?token=secret"},
		{Name: "x", Value: "public"},
	}
	block, err := e.Encode(0, fields, 4096)
	if err != nil {
		t.Fatal(err)
	}
	feedEncoder(t, d, updates.Bytes())
	if len(d.table.entries) != 1 || d.table.entries[0] != fields[len(fields)-1] {
		t.Fatalf("unexpected indexed entries %+v", d.table.entries)
	}
	got, err := d.Decode(0, block, nil)
	for i := range fields[:len(fields)-1] {
		fields[i].NeverIndex = true
	}
	if err != nil || !reflect.DeepEqual(got, fields) {
		t.Fatalf("got %+v err=%v", got, err)
	}
	if _, err = e.Encode(4, []HeaderField{{Name: "x", Value: strings.Repeat("z", 1024)}}, 4096); !errors.Is(err, ErrFieldSectionSize) {
		t.Fatalf("outbound limit not enforced: %v", err)
	}
}

func TestCancelWhileFieldLinesAreBeingRead(t *testing.T) {
	var output bytes.Buffer
	d := NewDecoder(128, 1, &output)
	feedEncoder(t, d, vector("3f61 41 78 01 79"))
	r, w := io.Pipe()
	defer w.Close()
	defer r.Close()
	result := make(chan error, 1)
	go func() {
		_, err := d.DecodeFrom(4, r, 4, nil)
		result <- err
	}()
	if _, err := w.Write(vector("0200 80")); err != nil {
		t.Fatal(err)
	}
	if err := d.Cancel(4); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(vector("c0")); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrCanceled) {
		t.Fatal(err)
	}
	if !bytes.Equal(output.Bytes(), vector("01 44")) {
		t.Fatalf("late acknowledgment on canceled stream: %x", output.Bytes())
	}
	// A later decode may reuse the reader, never its closed cancellation signal.
	if _, err := d.Decode(8, vector("0200 80"), nil); err != nil {
		t.Fatalf("cancellation leaked into another stream: %v", err)
	}
}

func FuzzFieldSection(f *testing.F) {
	for _, s := range []string{"0000 d1", "0280 10", "0200 40 01 79", "0000 21 78 81 ff", "ff ffff ffff ffff ffff 7f 00"} {
		f.Add(vector(s))
	}
	f.Fuzz(func(t *testing.T, block []byte) {
		d := NewDecoderWithLimits(io.Discard, 128, 0, 4096, 0)
		feedEncoder(t, d, vector("3f61 41 78 01 79"))
		fields, err := d.Decode(0, block, nil)
		if err != nil {
			return
		}
		var size uint64
		for _, field := range fields {
			size += field.size()
		}
		if size > 4096 {
			t.Fatalf("size=%d", size)
		}
	})
}

type limitedInstructions struct {
	bytes.Buffer
	credit uint64
}

func (w *limitedInstructions) AvailableCredit() uint64 { return w.credit }

func TestEncoderInsufficientInstructionCredit(t *testing.T) {
	for _, atSetup := range []uint64{0, 1, 64} {
		updates := &limitedInstructions{credit: atSetup}
		e := NewEncoder(updates)
		if err := e.Configure(4096, 1); err != nil {
			t.Fatal(err)
		}
		if atSetup < 3 && updates.Len() != 0 {
			t.Fatal("partially emitted capacity update")
		}
		d := NewDecoder(4096, 1, io.Discard)
		feedEncoder(t, d, updates.Bytes())
		updates.Reset()
		updates.credit = 1
		want := []HeaderField{{Name: "x", Value: "first"}}
		block, err := e.Encode(4, want, 1024)
		if err != nil || block[0] != 0 || updates.Len() != 0 {
			t.Fatalf("small window: %x, updates=%x, err=%v", block, updates.Bytes(), err)
		}
		if got, err := d.Decode(4, block, nil); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("literal fallback: %+v, %v", got, err)
		}
		updates.credit = 64
		block, err = e.Encode(8, want, 1024)
		if err != nil || (block[0] != 0) != (atSetup == 64) {
			t.Fatalf("credited window: %x, err=%v", block, err)
		}
		feedEncoder(t, d, updates.Bytes())
		if got, err := d.Decode(8, block, nil); err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("retry: %+v, %v", got, err)
		}
	}
}

func TestRFC9204Errata8410FirstEntry(t *testing.T) {
	// The first dynamic index is 0, but referencing it requires one
	// insertion. Required Insert Count is encoded as 2 for this table.
	var updates bytes.Buffer
	e := NewEncoder(&updates)
	if err := e.Configure(64, 1); err != nil {
		t.Fatal(err)
	}
	fields := []HeaderField{{Name: "x", Value: "1"}}
	block, err := e.Encode(0, fields, 1024)
	if err != nil || !bytes.Equal(block, vector("0280 10")) {
		t.Fatalf("post-base first insertion = %x, %v", block, err)
	}
	feedDecoder(t, e, vector("80"))
	block, err = e.Encode(4, fields, 1024)
	if err != nil || !bytes.Equal(block, vector("0200 80")) {
		t.Fatalf("relative first insertion = %x, %v", block, err)
	}
}

func TestDecodeStreamCancellation(t *testing.T) {
	stopped := make(chan struct{})
	close(stopped)
	for _, tc := range []struct {
		name, section     string
		ready, subscribed bool
		unread            int
	}{
		{"canceled before static prefix", "0000 d1", false, false, 3},
		{"canceled before dynamic prefix", "0200 80", true, false, 3},
		{"canceled while subscribing", "0200 80", false, true, 1},
		{"canceled before acknowledgment", "0200 80", true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var feedback bytes.Buffer
			d := NewDecoderWithLimits(&feedback, 128, 1, 1024, time.Second)
			if tc.ready {
				feedEncoder(t, d, vector("3f61 41 78 01 79"))
				feedback.Reset()
			}
			src := bytes.NewReader(vector(tc.section))
			n := src.Len()
			var subscribed bool
			_, err := d.DecodeStreamInto(nil, 4, src, uint64(n), func(wait bool) <-chan struct{} {
				subscribed = subscribed || wait
				if src.Len() == tc.unread {
					return stopped
				}
				return nil
			})
			if err != ErrCanceled || subscribed != tc.subscribed || src.Len() != tc.unread || feedback.Len() != 0 {
				t.Fatalf("err=%v subscribed=%v unread=%d feedback=%x", err, subscribed, src.Len(), feedback.Bytes())
			}
			if len(d.blocked)+len(d.active) != 0 {
				t.Fatal("canceled section remained active")
			}
		})
	}
}

func TestDecodeStreamLongPrefix(t *testing.T) {
	// Encoded Insert Count 256 needs two bytes. The second is a
	// continuation of the count, not the first byte of Delta Base.
	d := NewDecoder(MaxTableCapacity, 1, io.Discard)
	d.table.resize(MaxTableCapacity)
	want := HeaderField{Name: "x", Value: "y"}
	for range 255 {
		if err := d.table.insert(want); err != nil {
			t.Fatal(err)
		}
	}
	for _, split := range []bool{false, true} {
		src := bytes.NewReader(vector("ff01 00 80 ee"))
		var r io.Reader = src
		if split {
			r = iotest.OneByteReader(src)
		}
		fields, err := d.DecodeStreamInto(nil, 4, r, 4, func(wait bool) <-chan struct{} {
			if wait {
				t.Fatal("ready section requested a subscription")
			}
			return nil
		})
		if err != nil || len(fields) != 1 || fields[0] != want || src.Len() != 1 {
			t.Fatalf("split=%t fields=%v err=%v unread=%d", split, fields, err, src.Len())
		}
	}
}
