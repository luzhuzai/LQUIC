package http3

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
)

func TestTryUploadIncompleteSource(t *testing.T) {
	s := tryUploadSink{size: 128}
	if n, err := s.Write(make([]byte, 127)); n != 0 || err != errContinueUpload {
		t.Fatal(n, err)
	}
}

// Exercise short prefixes, body backpressure and admission of the full
// upload. Both supported sources must resume at precisely the next byte.
func TestTryMemoryUpload(t *testing.T) {
	for _, size := range []int{8192, 65536} {
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i*29 + i/127)
		}
		for _, credit := range []uint64{8, 2048, 1 << 20} {
			tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
				got, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(got, data) || r.ContentLength != int64(len(data)) {
					t.Errorf("size %d, credit %d: body %d, length %d, error %v", size, credit, len(got), r.ContentLength, err)
				}
			}, func(s *Server) { s.QUICConfig = &lquic.QUICConfig{InitialMaxStreamDataBidiRemote: credit} })
			for _, src := range []io.Reader{bytes.NewBuffer(data), bytes.NewReader(data)} {
				// Eight bytes of stream credit force more than 8,000
				// MAX_STREAM_DATA updates for a 64 KiB body. Allow for
				// instrumentation overhead while still bounding a stalled upload.
				timeout := 3 * time.Second
				if credit == 8 {
					timeout = 30 * time.Second
				}
				ctx, cancel := context.WithTimeout(t.Context(), timeout)
				req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, src)
				if err != nil {
					cancel()
					t.Fatal(err)
				}
				res, err := tr.RoundTrip(req)
				if err != nil {
					cancel()
					t.Fatalf("size %d, credit %d, %T: %v", size, credit, src, err)
				}
				_, err = io.ReadAll(res.Body)
				res.Body.Close()
				cancel()
				if err != nil {
					t.Fatalf("size %d, credit %d, %T: %v", size, credit, src, err)
				}
			}
		}
	}
}
