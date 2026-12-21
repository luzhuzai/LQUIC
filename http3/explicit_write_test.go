package http3

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
)

func TestExplicitFixedResponse(t *testing.T) {
	for _, path := range []string{"/write", "/copy", "/trailer"} {
		t.Run(path[1:], func(t *testing.T) {
			var queued atomic.Int32
			tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-State", "original")
				w.Header().Set("Content-Length", "3")
				w.WriteHeader(http.StatusOK)
				w.Header().Set("X-State", "changed")
				if n, err := w.Write([]byte("oops")); n != 0 || err != http.ErrContentLength {
					t.Errorf("oversize write = %d, %v", n, err)
				}
				if r.URL.Path == "/copy" {
					if n, err := io.CopyN(w, strings.NewReader("abc"), 3); n != 3 || err != nil {
						t.Errorf("copy = %d, %v", n, err)
					}
				} else {
					body := []byte("abc")
					if n, err := w.Write(body); n != 3 || err != nil {
						t.Errorf("write = %d, %v", n, err)
					}
					body[0] = 'x'
				}
				if r.URL.Path == "/trailer" {
					w.Header().Set(http.TrailerPrefix+"X-End", "done")
				}
			}, func(s *Server) {
				s.QUICConfig = &lquic.QUICConfig{StreamTrace: func(e lquic.StreamEvent) {
					if e.StreamID == 0 && e.Kind == lquic.StreamQueued {
						queued.Add(1)
					}
				}}
			})
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != "abc" || resp.Header.Get("X-State") != "original" {
				t.Fatalf("body=%q, headers=%v, err=%v", body, resp.Header, err)
			}
			if path == "/trailer" {
				if resp.Trailer.Get("X-End") != "done" {
					t.Fatal("missing late trailer")
				}
			} else if n := queued.Load(); n != 1 {
				t.Fatalf("got %d stream submissions, want one", n)
			}
		})
	}
}

func TestExplicitFixedResponseStreaming(t *testing.T) {
	for _, mode := range []string{"flush", "partial", "upload"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			proceed := make(chan struct{})
			tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Length", "3")
				w.WriteHeader(http.StatusOK)
				switch mode {
				case "flush":
					if err := http.NewResponseController(w).Flush(); err != nil {
						t.Error(err)
						return
					}
				case "partial":
					_, _ = io.WriteString(w, "a")
				case "upload":
					if body, err := io.ReadAll(r.Body); err != nil || string(body) != "request" {
						t.Errorf("upload = %q, %v", body, err)
						return
					}
				}
				select {
				case <-proceed:
				case <-ctx.Done():
					return
				}
				if mode == "partial" {
					_, _ = io.WriteString(w, "bc")
				} else {
					_, _ = io.WriteString(w, "abc")
				}
			})
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base, nil)
			var sink *io.PipeWriter
			if mode == "upload" {
				req.Body, sink = io.Pipe()
				defer sink.Close()
			}
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if mode == "upload" {
				_, _ = io.WriteString(sink, "request")
				sink.Close()
			}
			want := "abc"
			if mode == "partial" {
				var prefix [1]byte
				if _, err := io.ReadFull(resp.Body, prefix[:]); err != nil || prefix[0] != 'a' {
					t.Fatalf("prefix %q, %v", prefix, err)
				}
				want = "bc"
			}
			close(proceed)
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != want {
				t.Fatalf("body=%q, err=%v", body, err)
			}
		})
	}
}
