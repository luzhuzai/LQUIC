package http3

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestControllerReadDeadlines(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		ctl := http.NewResponseController(w)
		if err := ctl.EnableFullDuplex(); err != nil {
			t.Error(err)
		}
		if err := ctl.SetReadDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
			t.Error(err)
		}
		if r.URL.Path == "/cleared" {
			if err := ctl.SetReadDeadline(time.Time{}); err != nil {
				t.Error(err)
			}
			time.Sleep(30 * time.Millisecond)
			data, err := io.ReadAll(r.Body)
			if err != nil || string(data) != "ok" {
				t.Errorf("after clearing deadline, data=%q err=%v", data, err)
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/past" {
			if err := ctl.SetReadDeadline(time.Now().Add(-time.Minute)); err != nil {
				t.Error(err)
			}
		}
		if _, err := r.Body.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("read deadline: %v", err)
		}
		if err := ctl.SetReadDeadline(time.Now().Add(time.Minute)); err != nil {
			t.Error(err)
		}
		if _, err := r.Body.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("expired deadline was extended: %v", err)
		}
		w.WriteHeader(408)
	})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for _, path := range []string{"/past", "/blocked", "/cleared"} {
		pr, pw := io.Pipe()
		defer pw.Close()
		var body io.Reader = pr
		expected := 408
		if path == "/cleared" {
			body = strings.NewReader("ok")
			expected = 204
			_ = pr.Close()
		}
		req, _ := http.NewRequestWithContext(ctx, "POST", base+path, body)
		resp, err := tr.RoundTrip(req)
		pw.Close()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		_, err = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != expected || err != nil {
			t.Fatalf("%s status=%d err=%v", path, resp.StatusCode, err)
		}
	}
}

func TestControllerWriteDeadlines(t *testing.T) {
	startWrite := make(chan struct{})
	result := make(chan error, 1)
	tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
		ctl := http.NewResponseController(w)
		switch r.URL.Path {
		case "/blocked":
			if err := ctl.Flush(); err != nil {
				t.Error(err)
				return
			}
			select {
			case <-startWrite:
			case <-r.Context().Done():
				return
			}
			if err := ctl.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Error(err)
			}
			// The client deliberately does not read, eventually exhausting
			// the stream credit even on a fast link.
			block := make([]byte, 64<<10)
			for {
				if _, err := w.Write(block); err != nil {
					result <- err
					break
				}
			}
		case "/past":
			if err := ctl.SetWriteDeadline(time.Now()); err != nil {
				t.Error(err)
			}
			_, err := w.Write([]byte("late"))
			result <- err
		default:
			if err := ctl.SetWriteDeadline(time.Now().Add(20 * time.Millisecond)); err != nil {
				t.Error(err)
			}
			if err := ctl.SetWriteDeadline(time.Now().Add(time.Hour)); err != nil {
				t.Error(err)
			}
			time.Sleep(30 * time.Millisecond)
			_, err := io.WriteString(w, "ok")
			if err != nil {
				t.Error(err)
			}
			return
		}
		if err := ctl.SetWriteDeadline(time.Time{}); err != nil {
			t.Error(err)
		}
		if err := ctl.Flush(); !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("expired deadline was cleared: %v", err)
		}
	})
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	for _, path := range []string{"/blocked", "/past", "/refreshed"} {
		req, _ := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		resp, err := tr.RoundTrip(req)
		if path == "/past" {
			if err == nil {
				resp.Body.Close()
				t.Fatal("success after write deadline")
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if path == "/refreshed" {
			data, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || string(data) != "ok" {
				t.Fatalf("after refresh: %q err=%v", data, err)
			}
			continue
		}
		if path == "/blocked" {
			close(startWrite)
		}
		select {
		case err := <-result:
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("%s unexpected write error %v", path, err)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		if resp != nil {
			_, err := io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err == nil {
				t.Fatal("truncated response succeeded")
			}
		}
	}
}

func TestServerConfiguredDeadlines(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
			_, err := r.Body.Read(make([]byte, 1))
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Errorf("configured read deadline: %v", err)
			}
			w.WriteHeader(http.StatusRequestTimeout)
		}, func(s *Server) { s.ReadBodyTimeout = 20 * time.Millisecond })
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		reader, writer := io.Pipe()
		defer writer.Close()
		req, _ := http.NewRequestWithContext(ctx, "POST", base, reader)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusRequestTimeout {
			t.Fatalf("status %d", resp.StatusCode)
		}
	})
	t.Run("response", func(t *testing.T) {
		observed := make(chan error, 1)
		tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
			_, err := io.WriteString(w, "late response")
			observed <- err
		}, func(s *Server) { s.WriteTimeout = 20 * time.Millisecond })
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", base, nil)
		resp, err := tr.RoundTrip(req)
		if err == nil {
			resp.Body.Close()
			t.Fatal("expected a stream error")
		}
		select {
		case got := <-observed:
			if !errors.Is(got, os.ErrDeadlineExceeded) {
				t.Fatalf("configured write deadline: %v", got)
			}
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	})
}
