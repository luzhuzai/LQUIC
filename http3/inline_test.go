package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
)

func TestInlineRequest(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reader io.Reader
	}{
		{"nil", nil},
		{"empty", bytes.NewReader(nil)},
		{"buffer", bytes.NewBufferString(strings.Repeat("a", 63))},
		{"string", strings.NewReader(strings.Repeat("a", 64))},
		{"bytes", bytes.NewReader(bytes.Repeat([]byte{'a'}, maxInlineBody))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", "https://example.org/", tc.reader)
			if err != nil {
				t.Fatal(err)
			}
			n := int(req.ContentLength)
			block := make([]byte, maxInlineMessage-n)
			if !canInlineRequest(req, block) || canInlineRequest(req, append(block, 0)) {
				t.Fatal("incorrect eligibility at the message size boundary")
			}
			var want bytes.Buffer
			if err = writeFrame(&want, frameHeaders, block); err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				if err = writeFrame(&want, frameData, bytes.Repeat([]byte{'a'}, n)); err != nil {
					t.Fatal(err)
				}
			}
			b, err := prepareRequest(block, requestUpload{Body: req.Body, ContentLength: req.ContentLength})
			if err != nil {
				t.Fatal(err)
			}
			defer inlineFrames.Put(b)
			if !bytes.Equal(b.data[:b.n], want.Bytes()) {
				t.Fatal("wrong HEADERS or DATA bytes")
			}
		})
	}
}

func TestInlineRequestFallback(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
	}{
		{"connect", func(r *http.Request) { r.Method = http.MethodConnect }},
		{"expect", func(r *http.Request) { r.Header["expect"] = []string{"100-continue"} }},
		{"trailer", func(r *http.Request) { r.Trailer = http.Header{"X-Sum": {"123"}} }},
		{"declared", func(r *http.Request) { r.Header.Set("Trailer", "X-Sum") }},
		{"unknown", func(r *http.Request) { r.ContentLength = -1 }},
		{"short", func(r *http.Request) { r.ContentLength++ }},
		{"long", func(r *http.Request) { r.ContentLength-- }},
		{"large", func(r *http.Request) {
			r.Body = io.NopCloser(bytes.NewReader(make([]byte, maxInlineBody+1)))
			r.ContentLength = maxInlineBody + 1
		}},
		{"custom", func(r *http.Request) {
			// Even an io.NopCloser with WriterTo and a GetBody might block.
			r.Body = io.NopCloser(struct{ *strings.Reader }{strings.NewReader("abc")})
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest("POST", "https://example.org/", strings.NewReader("abc"))
			if err != nil {
				t.Fatal(err)
			}
			tc.change(req)
			if canInlineRequest(req, []byte{0, 0}) {
				t.Fatal("selected fast path")
			}
		})
	}
}

func TestInlineExchange(t *testing.T) {
	for _, name := range []string{"single-submit", "limited-credit"} {
		t.Run(name, func(t *testing.T) {
			var clientWrites, serverWrites atomic.Int32
			var handlerDone, premature atomic.Bool
			var client, server lquic.QUICConfig
			if name == "limited-credit" {
				server.InitialMaxStreamDataBidiRemote = 64
				client.InitialMaxStreamDataBidiLocal = 64
			}
			client.StreamTrace = func(e lquic.StreamEvent) {
				if e.StreamID == 0 && e.Kind == lquic.StreamQueued {
					clientWrites.Add(1)
				}
			}
			server.StreamTrace = func(e lquic.StreamEvent) {
				if e.StreamID != 0 {
					return
				}
				switch e.Kind {
				case lquic.StreamHandlerDone:
					handlerDone.Store(true)
				case lquic.StreamQueued:
					if !handlerDone.Load() {
						premature.Store(true)
					}
					serverWrites.Add(1)
				}
			}
			data := bytes.Repeat([]byte("a"), 1024)
			tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
				got, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(got, data) {
					t.Errorf("upload=%d bytes, %v", len(got), err)
					return
				}
				w.Header().Set("Content-Length", "1024")
				if _, err := w.Write(got); err != nil {
					t.Error(err)
				}
			}, func(s *Server) { s.QUICConfig = &server })
			tr.QUICConfig = &client
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, "POST", base, bytes.NewReader(data))
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			got, err := io.ReadAll(resp.Body)
			if err != nil || !bytes.Equal(got, data) {
				t.Fatalf("response=%d bytes, %v", len(got), err)
			}
			c, s := clientWrites.Load(), serverWrites.Load()
			if !handlerDone.Load() || premature.Load() {
				t.Fatal("response was submitted before handler completion")
			}
			if name == "single-submit" && (c != 1 || s != 1) {
				t.Fatalf("expected one submission in each direction, got %d and %d", c, s)
			}
			if name == "limited-credit" && (c <= 1 || s <= 1) {
				t.Fatalf("flow control did not split both messages, got %d and %d", c, s)
			}
		})
	}
}

func TestInlineResponseWriteDeadline(t *testing.T) {
	flushed := make(chan error, 1)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		if _, err := io.WriteString(w, "ok"); err != nil {
			t.Error(err)
		}
		ctl := http.NewResponseController(w)
		if err := ctl.SetWriteDeadline(time.Now()); err != nil {
			t.Error(err)
		}
		flushed <- ctl.Flush()
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	if resp, err := tr.RoundTrip(req); err == nil {
		resp.Body.Close()
		t.Fatal("expired response was delivered")
	} else if ctx.Err() != nil {
		t.Fatal(ctx.Err())
	}
	select {
	case err := <-flushed:
		if !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("flush after deadline: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func TestInlineEarlyResponseWhileUploadBlocked(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	release := make(chan struct{})
	payload := bytes.Repeat([]byte("a"), 1024)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
			return
		}
		select {
		case <-release:
		case <-ctx.Done():
			return
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, payload) {
			t.Errorf("upload after early headers=%d, %v", len(got), err)
		}
	}, func(s *Server) {
		s.QUICConfig = &lquic.QUICConfig{InitialMaxStreamDataBidiRemote: 128}
	})
	req, _ := http.NewRequestWithContext(ctx, "POST", base, bytes.NewReader(payload))
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	close(release)
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatal(err)
	}
}

func TestInlineCancelBlockedUpload(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	started := make(chan struct{})
	stopped := make(chan struct{})
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		close(started)
		select {
		case <-r.Context().Done():
			close(stopped)
		case <-ctx.Done():
		}
	}, func(s *Server) {
		s.QUICConfig = &lquic.QUICConfig{InitialMaxStreamDataBidiRemote: 128}
	})
	reqCtx, abort := context.WithCancel(ctx)
	defer abort()
	req, _ := http.NewRequestWithContext(reqCtx, "POST", base, bytes.NewReader(make([]byte, 1024)))
	result := tr.asyncRequest(req)
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	abort()
	if r := clientReply(t, ctx, result); !errors.Is(r.err, context.Canceled) {
		t.Fatalf("blocked upload after cancel: %v", r.err)
	}
	select {
	case <-stopped:
	case <-ctx.Done():
		t.Fatal("server did not observe cancellation")
	}
}

func TestInlineResponseLateTrailerAndOwnership(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Value", "original")
		w.Header().Set("Content-Length", "3")
		data := []byte("abc")
		if n, err := w.Write(data); n != 3 || err != nil {
			t.Errorf("Write=%d, %v", n, err)
		}
		if _, err := w.Write(data); !errors.Is(err, http.ErrContentLength) {
			t.Errorf("second Write=%v", err)
		}
		data[0] = 'x'
		w.Header().Set("X-Value", "changed")
		w.Header().Set(http.TrailerPrefix+"X-End", "late")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || string(got) != "abc" || resp.Header.Get("X-Value") != "original" || resp.Trailer.Get("X-End") != "late" {
		t.Fatalf("body=%q header=%v trailer=%v err=%v", got, resp.Header, resp.Trailer, err)
	}
}

func TestInlineFlushBeforeFixedLengthStreamingUpload(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		if _, err := io.WriteString(w, "ok"); err != nil {
			t.Error(err)
			return
		}
		if err := http.NewResponseController(w).Flush(); err != nil {
			t.Error(err)
			return
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != "abc" {
			t.Errorf("upload=%q, %v", got, err)
		}
		w.Header().Set(http.TrailerPrefix+"X-Done", "yes")
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", base, strings.NewReader("abc"))
	// Leave the known ContentLength and GetBody in place. Headers and
	// the flushed response must arrive before this body produces data.
	src, sink := io.Pipe()
	defer sink.Close()
	req.Body = src
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var prefix [2]byte
	if _, err = io.ReadFull(resp.Body, prefix[:]); err != nil || string(prefix[:]) != "ok" {
		t.Fatalf("flushed response=%q, %v", prefix, err)
	}
	if _, err = io.WriteString(sink, "abc"); err != nil {
		t.Fatal(err)
	}
	sink.Close()
	if rest, err := io.ReadAll(resp.Body); err != nil || len(rest) != 0 || resp.Trailer.Get("X-Done") != "yes" {
		t.Fatalf("unexpected suffix=%q, trailer=%v, %v", rest, resp.Trailer, err)
	}
}

func BenchmarkInlineRequest(b *testing.B) {
	block := make([]byte, 80)
	body := make([]byte, maxInlineBody)
	reader := bytes.NewReader(body)
	req, err := http.NewRequest("POST", "https://example.org/", reader)
	if err != nil {
		b.Fatal(err)
	}
	upload := requestUpload{Body: req.Body, ContentLength: req.ContentLength}
	b.ReportAllocs()
	for b.Loop() {
		reader.Reset(body)
		if !canInlineRequest(req, block) {
			b.Fatal("not inline")
		}
		frame, err := prepareRequest(block, upload)
		if err != nil {
			b.Fatal(err)
		}
		inlineFrames.Put(frame)
	}
}

func TestByteSource(t *testing.T) {
	const size = maxInlineBody + 1
	data := make([]byte, size)
	for _, tc := range []struct {
		name string
		src  io.Reader
		size int64
		want bool
	}{
		{"reader", bytes.NewReader(data), size, true},
		{"buffer", bytes.NewBuffer(data), size, true},
		{"string", strings.NewReader(string(data)), size, false},
		{"small", bytes.NewReader(data[:maxInlineBody]), maxInlineBody, false},
		{"unknown", bytes.NewReader(data), -1, false},
		{"short", bytes.NewReader(data), size + 1, false},
		{"long", bytes.NewReader(append(data, 0)), size, false},
		{"custom", struct{ *bytes.Reader }{bytes.NewReader(data)}, size, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upload := requestUpload{Body: io.NopCloser(tc.src), ContentLength: tc.size}
			if got := upload.byteSource() != nil; got != tc.want {
				t.Fatalf("selected direct DATA = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestByteSourceUpload(t *testing.T) {
	data := bytes.Repeat([]byte("body"), 16<<10)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		got, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(got, data) || r.Trailer.Get("X-End") != r.Header.Get("X-Want-End") {
			t.Errorf("upload=%d bytes, err=%v, trailer=%v", len(got), err, r.Trailer)
		}
	}, func(s *Server) { s.QUICConfig = &lquic.QUICConfig{InitialMaxStreamDataBidiRemote: 2048} })
	for i, body := range []io.Reader{bytes.NewBuffer(data), bytes.NewReader(data)} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		req, err := http.NewRequestWithContext(ctx, "POST", base, body)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		if i == 0 {
			req.Header.Set("X-Want-End", "ok")
			req.Trailer = http.Header{"X-End": {"ok"}}
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			cancel()
			t.Fatal(err)
		}
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
}
