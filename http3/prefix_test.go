package http3

import (
	"bytes"
	"testing"
)

func TestDataFramePrefix(t *testing.T) {
	buf := make([]byte, 32<<10)
	for _, n := range []int{len(buf) - dataFramePrefix, 16384, 16383, 64, 63, 1, 1024} {
		payload := bytes.Repeat([]byte{byte(n)}, n)
		copy(buf[dataFramePrefix:], payload)
		var want bytes.Buffer
		if err := writeFrame(&want, frameData, payload); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(prependDataFrame(buf, n), want.Bytes()) {
			t.Fatal(n)
		}
	}
}
