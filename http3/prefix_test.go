package http3

import (
	"bytes"
	"testing"
)

func TestRequestDataPrefix(t *testing.T) {
	buf := make([]byte, requestPrefix+(16<<10))
	for _, n := range []int{16384, 16383, 64, 63, 1, 1024} {
		payload := bytes.Repeat([]byte{byte(n)}, n)
		copy(buf[requestPrefix:], payload)
		var want bytes.Buffer
		if err := writeFrame(&want, frameData, payload); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(requestDataFrame(buf, n), want.Bytes()) {
			t.Fatal(n)
		}
	}
}
