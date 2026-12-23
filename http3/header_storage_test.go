package http3

import (
	"io"
	"net/http"
	"testing"
	"time"
)

func TestDecodedHeaderValueIsolation(t *testing.T) {
	fields := section(":method", "GET", ":scheme", "https", ":authority", "example.test", ":path", "/",
		"x-one", "a", "x-two", "b", "x-three", "c", "x-three", "d")
	req, err := decodeRequest(fields)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := decodeResponse(req, section(":status", "200", "x-one", "a", "x-two", "b", "x-three", "c", "x-three", "d"))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []http.Header{req.Header, resp.Header} {
		h.Add("X-One", "extra")
		if h.Get("X-Two") != "b" || len(h.Values("X-Three")) != 2 || h.Values("X-Three")[1] != "d" {
			t.Fatalf("appending a value changed a different header: %#v", h)
		}
	}
}

func TestResponseHeaderNormalization(t *testing.T) {
	for _, h := range []http.Header{
		{"content-length": {"1"}},
		{"Content-Length": {"1", "1"}},
		{"Trailer": {"X-Final"}},
		{http.TrailerPrefix + "X-Final": {"after"}},
	} {
		if canEncodeDirectly(h) {
			t.Fatalf("requires a private copy: %v", h)
		}
	}
}

func TestResponseDateTracksClock(t *testing.T) {
	for _, sec := range []int64{1, 1, 2, 0, -1, 1} {
		now := time.Unix(sec, 999999999)
		if got, want := responseDate(now), now.UTC().Format(http.TimeFormat); got != want {
			t.Fatalf("Date %q, want %q", got, want)
		}
	}
}

func TestHeaderTimerRepeatedStop(t *testing.T) {
	s := &Server{ReadHeaderTimeout: time.Hour}
	timer := s.headerDeadline(nil)
	if !timer.stop() || !timer.stop() {
		t.Fatal("stop changed its result on the same deadline")
	}
	s.ReadHeaderTimeout = -1
	timer = s.headerDeadline(nil)
	if !timer.stop() {
		t.Fatal("disabled deadline reported expiration")
	}
}

func TestLateResponseTrailerAfterDirectCommit(t *testing.T) {
	tr, base := testHTTP3(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-State", "committed")
		w.WriteHeader(http.StatusOK)
		w.Header().Set("X-State", "later")
		w.Header().Set(http.TrailerPrefix+"X-Final", "done")
	})
	req, err := http.NewRequestWithContext(t.Context(), "GET", base+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	if resp.Header.Get("X-State") != "committed" || resp.Trailer.Get("X-Final") != "done" {
		t.Fatalf("headers %v, trailers %v", resp.Header, resp.Trailer)
	}
}
