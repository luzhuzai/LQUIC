package http3

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"testing"
)

type frameWriter struct {
	bytes.Buffer
	writes   int
	maxWrite int
}

func (w *frameWriter) Write(p []byte) (int, error) {
	w.writes++
	return w.Buffer.Write(p[:min(len(p), w.maxWrite)])
}

func TestFrameWriteBoundaries(t *testing.T) {
	for _, n := range []int{0, 63, 64, 1024, 1025, 16383, 16384} {
		payload := bytes.Repeat([]byte{0xf8}, n)
		for _, maxWrite := range []int{3, 65536} {
			w := frameWriter{maxWrite: maxWrite}
			if err := writeFrame(&w, framePriorityUpdateRequest, payload); err != nil {
				t.Fatal(err)
			}
			if maxWrite >= 65536 {
				want := 1
				if n > 1024 {
					want++
				}
				if w.writes != want {
					t.Fatalf("%d bytes: %d writes, want %d", n, w.writes, want)
				}
			}
			if typ, err := readVarint(&w); typ != framePriorityUpdateRequest || err != nil {
				t.Fatal(typ, err)
			}
			if size, err := readVarint(&w); size != uint64(n) || err != nil || !bytes.Equal(w.Bytes(), payload) {
				t.Fatal(size, n, err)
			}
		}
	}
	if err := writeFrame(&frameWriter{}, frameHeaders, nil); !errors.Is(err, io.ErrShortWrite) {
		t.Fatal(err)
	}
	w := frameWriter{maxWrite: 32}
	if err := writeFrame(&w, 1<<62, nil); err == nil || w.writes != 0 {
		t.Fatal("invalid type written")
	}
}

func BenchmarkHTTP3Frame(b *testing.B) {
	for _, n := range []int{64, 512, 1024, 16384} {
		payload := make([]byte, n)
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				if err := writeFrame(io.Discard, frameData, payload); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func TestCombinedResponseStart(t *testing.T) {
	for _, size := range []int{16, 1024, 1452} {
		block := bytes.Repeat([]byte{1}, size)
		data := bytes.Repeat([]byte{2}, 1024)
		var expected bytes.Buffer
		if err := writeFrame(&expected, frameHeaders, block); err != nil {
			t.Fatal(err)
		}
		if err := writeFrame(&expected, frameData, data); err != nil {
			t.Fatal(err)
		}
		for _, maxWrite := range []int{9, 4096} {
			w := frameWriter{maxWrite: maxWrite}
			if err := writeResponseStart(&w, block, data); err != nil || !bytes.Equal(w.Bytes(), expected.Bytes()) {
				t.Fatal(err)
			}
			if size == 16 && maxWrite == 4096 && w.writes != 1 {
				t.Fatal("split short response")
			}
		}
	}
}
