package http3

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
)

func TestConnectDuplex(t *testing.T) {
	tunnel := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ConnectProtocol(r) == "" {
			if r.RequestURI != "target.example:443" || r.URL.Path != "" || r.URL.Scheme != "" || r.Host != "target.example:443" {
				t.Errorf("invalid authority target: %v", r)
			}
		} else if ConnectProtocol(r) != "example" || r.URL.Path != "/tunnel" || r.URL.Scheme != "https" {
			t.Errorf("extended CONNECT: %v", r)
		}
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Error(err)
		}
	})
	tr, base := testHTTP3(t, nil, func(s *Server) { s.ConnectHandler = tunnel })
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	for _, extended := range []bool{false, true} {
		r, w := io.Pipe()
		req, err := http.NewRequestWithContext(ctx, http.MethodConnect, base+"/tunnel", r)
		if err != nil {
			t.Fatal(err)
		}
		if extended {
			req, err = WithConnectProtocol(req, "example")
			if err != nil {
				t.Fatal(err)
			}
		} else {
			req.Host = "target.example:443"
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != 200 {
			t.Fatalf("status %v", resp.StatusCode)
		}
		for _, part := range []string{"first", "second"} {
			if _, err = io.WriteString(w, part); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(part))
			if _, err = io.ReadFull(resp.Body, got); err != nil || string(got) != part {
				t.Fatalf("got %q %v", got, err)
			}
		}
		_ = w.Close()
		rest, err := io.ReadAll(resp.Body)
		if err != nil || len(rest) != 0 {
			t.Fatalf("end %q %v", rest, err)
		}
		_ = resp.Body.Close()
	}
}

func TestConnectValidation(t *testing.T) {
	req, _ := http.NewRequest(http.MethodConnect, "https://example.org/", nil)
	if _, err := requestFields(req); err == nil {
		t.Fatal("accepted missing port")
	}
	if _, err := WithConnectProtocol(req, "bad token"); err == nil {
		t.Fatal("accepted invalid protocol")
	}
	base := []qpack.HeaderField{{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "example.org:443"}}
	for _, f := range []qpack.HeaderField{{Name: ":protocol", Value: ""}, {Name: ":protocol", Value: "extended"}, {Name: ":scheme", Value: "https"}, {Name: ":path", Value: "/"}} {
		if _, err := decodeRequest(append(base, f)); err == nil {
			t.Fatalf("accepted malformed CONNECT with %v", f)
		}
	}
	if _, err := readVarint(strings.NewReader("\x40")); err != io.ErrUnexpectedEOF {
		t.Fatalf("partial varint = %v", err)
	}
}
