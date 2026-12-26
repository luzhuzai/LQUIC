package http3

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"
)

type lastResponseRead struct {
	data []byte
	err  error
}

func (r lastResponseRead) Read(p []byte) (int, error) {
	return copy(p, r.data), r.err
}

func TestResponseReadFrom(t *testing.T) {
	payload := bytes.Repeat([]byte("packet-stream-"), 9413)
	interrupted := errors.New("interrupted source")
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		rf, ok := w.(io.ReaderFrom)
		if !ok {
			t.Error("response writer is missing ReadFrom")
			return
		}
		switch req.URL.Path {
		case "/file":
			http.ServeContent(w, req, "payload.bin", time.Time{}, bytes.NewReader(payload))
		case "/short":
			w.Header().Set("Content-Length", "5")
			if n, err := io.CopyN(w, bytes.NewReader(payload), 5); n != 5 || err != nil {
				t.Errorf("short read = %d, %v", n, err)
			}
		case "/interrupted":
			w.Header().Set("Trailer", "X-Complete")
			if n, err := rf.ReadFrom(lastResponseRead{payload[:16], interrupted}); n != 16 || err != interrupted {
				t.Errorf("interrupted read = %d, %v", n, err)
			}
			if n, err := rf.ReadFrom(lastResponseRead{payload[16:100], io.EOF}); n != 84 || err != nil {
				t.Errorf("final read = %d, %v", n, err)
			}
			w.Header().Set("X-Complete", "yes")
		case "/length":
			w.Header().Set("Content-Length", "3")
			w.WriteHeader(200)
			if n, err := rf.ReadFrom(lastResponseRead{payload[:4], io.EOF}); n != 0 || err != http.ErrContentLength {
				t.Errorf("unexpected length = %d, %v", n, err)
			}
			_, _ = w.Write(payload[:3])
		}
	})
	for _, c := range []struct {
		path string
		size int
	}{
		{"file", len(payload)}, {"short", 5}, {"interrupted", 100}, {"length", 3},
	} {
		t.Run(c.path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), "GET", fmt.Sprintf("%s/%s", base, c.path), nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || !bytes.Equal(body, payload[:c.size]) {
				t.Fatalf("body bytes = %d, want %d, err = %v", len(body), c.size, err)
			}
			if c.path == "interrupted" && resp.Trailer.Get("X-Complete") != "yes" {
				t.Error("missing trailer")
			}
		})
	}
}

func TestResponseReadFromStalled(t *testing.T) {
	w := new(responseWriter)
	if n, err := w.ReadFrom(lastResponseRead{}); n != 0 || err != io.ErrNoProgress {
		t.Fatalf("stalled read = %d, %v", n, err)
	}
}

// Alternate a tiny read and a long one. An implementation that reuses a
// published buffer on the next read will overwrite an earlier DATA frame.
type mixedBodyReader struct {
	body  []byte
	calls int
	last  error
}

func (r *mixedBodyReader) Read(dst []byte) (int, error) {
	r.calls++
	if r.calls%2 == 0 {
		dst = dst[:min(17, len(dst))]
	}
	n := copy(dst, r.body)
	r.body = r.body[n:]
	if len(r.body) == 0 {
		return n, r.last
	}
	return n, nil
}

func TestReadFromMixedChunks(t *testing.T) {
	data := make([]byte, 128<<10)
	for i := range data {
		data[i] = byte(i*23 + i/4096)
	}
	stop := errors.New("end of source")
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		var source io.Reader = &mixedBodyReader{body: data, last: stop}
		want := stop
		switch req.URL.Path {
		case "/fixed":
			w.Header().Set("Content-Length", fmt.Sprint(len(data)))
			w.WriteHeader(http.StatusOK)
			source = io.LimitReader(bytes.NewReader(data), int64(len(data)))
			want = nil
		case "/partial":
			source = io.LimitReader(source, int64(len(data)+32))
		}
		n, err := w.(io.ReaderFrom).ReadFrom(source)
		if err != want || n != int64(len(data)) {
			t.Errorf("read %d bytes, err %v, want %v", n, err, want)
		}
	})
	for _, path := range []string{"fixed", "partial", "unbounded"} {
		t.Run(path, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+"/"+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("body corrupted, n=%d err=%v", len(got), err)
			}
		})
	}
}
