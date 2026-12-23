package http3

import (
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
)

func TestRequestPseudoHeaderPresence(t *testing.T) {
	standard := section(":method", "CONNECT", ":authority", "example.org:443")
	for _, name := range []string{":scheme", ":path", ":protocol"} {
		if _, err := decodeRequest(append(standard, section(name, "")...)); err == nil {
			t.Errorf("accepted empty %s in standard CONNECT", name)
		}
	}
	extended := section(":method", "CONNECT", ":authority", "example.org:443", ":scheme", "https", ":path", "/", ":protocol", "websocket")
	if _, err := decodeRequest(extended); err != nil {
		t.Fatalf("extended CONNECT: %v", err)
	}
	for _, f := range extended {
		if _, err := decodeRequest(append(section(f.Name, ""), extended...)); err == nil {
			t.Errorf("accepted repeated %s after an empty value", f.Name)
		}
	}
}

func TestServerFieldNames(t *testing.T) {
	if len(serverCanonicalNames) != len(serverWireNames) {
		t.Fatal("mismatched number of canonical and wire names")
	}
	for wire, key := range serverCanonicalNames {
		if !validFieldName(wire) || isForbiddenHeader(wire) || wire == "host" ||
			key != http.CanonicalHeaderKey(wire) || serverWireNames[key] != wire {
			t.Errorf("invalid server field names %q / %q", wire, key)
		}
	}
}

func TestResponseFieldsWireNames(t *testing.T) {
	for _, name := range []string{"Content-Type", "Content-Length", "Set-Cookie", "X-Trace-ID", "sErVeR"} {
		for _, status := range []int{200, 206, 418} {
			fields, err := responseFields(http.Header{name: {"a", "b"}}, status, nil)
			if err != nil || len(fields) < 3 || fields[0].Name != ":status" || fields[0].Value != strconv.Itoa(status) ||
				fields[1].Name != strings.ToLower(name) || fields[1].Value != "a" || fields[2].Name != fields[1].Name || fields[2].Value != "b" {
				t.Errorf("response %d %s: %v, %v", status, name, fields, err)
			}
		}
	}
	for _, name := range []string{"TE", "cOnNection", "Proxy-Connection", "Upgrade", "Keep-Alive", "Transfer-Encoding", "", "Bad Header", "Key"} {
		if _, err := responseFields(http.Header{name: {"a"}}, 200, nil); err == nil {
			t.Errorf("accepted response field %q", name)
		}
	}
}

func BenchmarkServerHeaders(b *testing.B) {
	b.Run("Request", func(b *testing.B) {
		fields := section(":method", "POST", ":scheme", "https", ":authority", "example.test:443", ":path", "/items",
			"user-agent", "example", "content-type", "application/json", "content-length", "1024", "x-id", "abc")
		for b.Loop() {
			if _, err := decodeRequest(fields); err != nil {
				b.Fatal(err)
			}
		}
	})
	for _, tc := range []struct {
		name string
		h    http.Header
	}{
		{"Response", http.Header{"Content-Type": {"application/json"}, "Content-Length": {"1024"}, "X-Id": {"abc"}}},
		{"Download", http.Header{
			"Content-Type": {"application/octet-stream"}, "Content-Length": {"4194304"},
			"Last-Modified": {"Thu, 01 Jan 1970 00:00:00 GMT"}, "Accept-Ranges": {"bytes"}, "Etag": {"abc"},
		}},
		{"Custom", http.Header{"X-Tag": {"abc"}, "X-Id": {"1234"}, "X-Trace": {"abcdef"}}},
	} {
		b.Run(tc.name, func(b *testing.B) {
			var scratch [12]qpack.HeaderField
			for b.Loop() {
				if _, err := responseFields(tc.h, 200, scratch[:0]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
	b.Run("Deadline", func(b *testing.B) {
		s := Server{ReadHeaderTimeout: time.Hour}
		for b.Loop() {
			timer := s.headerDeadline(nil)
			if !timer.stop() {
				b.Fatal("deadline expired")
			}
		}
	})
}
