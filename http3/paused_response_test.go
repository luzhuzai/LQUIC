package http3

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

type pausedResponseReader struct {
	sent   bool
	resume <-chan struct{}
}

func (r *pausedResponseReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		return copy(p, "abc"), nil
	}
	<-r.resume
	return 0, io.EOF
}

// The source is allowed to wait for the client before reporting EOF.
func TestReadFromDeliversFixedResponseBeforeSourceEOF(t *testing.T) {
	for _, mode := range []string{"explicit", "implicit"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			resume, release := context.WithCancel(ctx)
			defer release()
			tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "3")
				if mode == "explicit" {
					w.WriteHeader(http.StatusOK)
				}
				if n, err := io.Copy(w, &pausedResponseReader{resume: resume.Done()}); n != 3 || err != nil {
					t.Errorf("copy = %d, %v", n, err)
				}
				w.Header().Set(http.TrailerPrefix+"X-End", "received")
			})
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal("headers blocked waiting for EOF", err)
			}
			defer resp.Body.Close()
			var got [3]byte
			if _, err := io.ReadFull(resp.Body, got[:]); err != nil || string(got[:]) != "abc" {
				t.Fatal("body blocked waiting for EOF", err)
			}
			release()
			if extra, err := io.ReadAll(resp.Body); err != nil || len(extra) != 0 || resp.Trailer.Get("X-End") != "received" {
				t.Fatalf("extra %q, trailers %v, err %v", extra, resp.Trailer, err)
			}
		})
	}
}
