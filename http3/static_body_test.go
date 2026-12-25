package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"testing"
	"time"
)

// An unknown writer must never receive a slice into the body, even when
// it implements ReaderFrom or violates the io.Writer contract.
type staticTestSink struct {
	n   int
	err error
}

func (w staticTestSink) Write(p []byte) (int, error) {
	if cap(p) != len(p) {
		return 0, errors.New("writer can see the unused scratch buffer")
	}
	clear(p)
	return min(len(p), w.n), w.err
}

func (w staticTestSink) ReadFrom(r io.Reader) (int64, error) {
	if wt, ok := r.(io.WriterTo); ok {
		return wt.WriteTo(w)
	}
	return io.Copy(struct{ io.Writer }{w}, r)
}

func TestStaticBodyIsolation(t *testing.T) {
	want := bytes.Repeat([]byte("static"), 20000)
	input := bytes.Clone(want)
	body := NewStaticBody(input)
	clear(input)
	if body.Size() != int64(len(want)) {
		t.Fatal("incorrect size")
	}
	for _, err := range []error{nil, io.ErrClosedPipe} {
		r := body.Open()
		n, e := io.Copy(staticTestSink{37, err}, r)
		if n != 37 || err == nil && !errors.Is(e, io.ErrShortWrite) || err != nil && !errors.Is(e, err) {
			t.Fatal("short copy", n, e)
		}
		if at, err := r.Seek(0, io.SeekCurrent); at != n || err != nil {
			t.Fatal("cursor lost unwritten bytes", at, n, err)
		}
		if _, err := r.Seek(3, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		var got [8]byte
		if _, err := r.(io.ReaderAt).ReadAt(got[:], 1); err != nil || !bytes.Equal(got[:], want[1:9]) {
			t.Fatal("ReadAt", got, err)
		}
		var dst bytes.Buffer
		if _, err := io.Copy(&dst, r); err != nil || !bytes.Equal(dst.Bytes(), want[3:]) {
			t.Fatal("fallback changed snapshot", err)
		}
		r.Close()
	}
	r := body.Open()
	if n, err := io.Copy(staticTestSink{n: len(want)}, r); n != body.Size() || err != nil {
		t.Fatal("scratch copy", n, err)
	}
	r.Close()
	r = (StaticBody{}).Open()
	if n, err := io.Copy(io.Discard, r); n != 0 || err != nil {
		t.Fatal("empty body", n, err)
	}
	r.Close()
}

// Use independent cursors on a shared object. Cover normal io.Copy,
// explicitly committed headers, HEAD, late trailers and concurrent streams.
func TestStaticBodyHTTP3(t *testing.T) {
	data := bytes.Repeat([]byte("snapshot!"), 130000)
	body := NewStaticBody(data)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, req *http.Request) {
		r := body.Open()
		defer r.Close()
		var start int64
		if req.URL.Path == "/small" {
			start, _ = r.Seek(-333, io.SeekEnd)
		}
		size := body.Size() - start
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		if req.URL.Path != "/implicit" {
			w.WriteHeader(http.StatusOK)
		}
		if req.URL.Path == "/immutable" {
			dst, ok := w.(ImmutableWriter)
			if !ok {
				t.Error("response writer lost its immutable write capability")
				return
			}
			if n, err := dst.WriteImmutable(data); int64(n) != size || err != nil {
				t.Errorf("WriteImmutable = %d, %v", n, err)
			}
		} else if n, err := io.Copy(w, r); n != size || err != nil {
			t.Errorf("copy = %d, %v", n, err)
		}
		if req.Method != http.MethodHead {
			w.Header().Set(http.TrailerPrefix+"X-End", "ok")
		}
	})
	for _, mode := range []string{"implicit", "explicit", "small", "head", "immutable"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			method, want := http.MethodGet, data
			if mode == "small" {
				want = data[len(data)-333:]
			}
			if mode == "head" {
				method, want = http.MethodHead, nil
			}
			req, _ := http.NewRequestWithContext(ctx, method, base+"/"+mode, nil)
			res, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			got, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != 200 || !bytes.Equal(got, want) {
				t.Fatalf("got status %d, size %d, err %v", res.StatusCode, len(got), err)
			}
			if method != http.MethodHead && res.Trailer.Get("X-End") != "ok" {
				t.Fatal("trailer missing")
			}
		})
	}
}

func TestStaticBodyContentLength(t *testing.T) {
	w := &responseWriter{status: http.StatusOK, expected: 1, req: responseRequest{Method: http.MethodGet}}
	r := NewStaticBody(make([]byte, 3<<10)).Open()
	defer r.Close()
	if n, err := io.Copy(w, r); n != 0 || !errors.Is(err, http.ErrContentLength) {
		t.Fatal(n, err)
	}
	if at, err := r.Seek(0, io.SeekCurrent); err != nil || at != 0 {
		t.Fatal("failed copy advanced cursor", at, err)
	}
}
