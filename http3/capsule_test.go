package http3

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"testing"
	"testing/iotest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/qpack"
)

func TestDatagramCapsuleStreaming(t *testing.T) {
	var b bytes.Buffer
	if err := writeFrame(&b, 1<<31, bytes.Repeat([]byte("x"), 70000)); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "too long", "ok"} {
		if err := WriteDatagramCapsule(&b, []byte(v)); err != nil {
			t.Fatal(err)
		}
	}
	var dst [2]byte
	r := iotest.OneByteReader(&b)
	if n, err := ReadDatagramCapsule(r, dst[:]); n != 0 || err != nil {
		t.Fatal(n, err)
	}
	if _, err := ReadDatagramCapsule(r, dst[:]); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	if n, err := ReadDatagramCapsule(r, dst[:]); n != 2 || string(dst[:]) != "ok" || err != nil {
		t.Fatal(n, err)
	}
	if _, err := ReadDatagramCapsule(r, dst[:]); err != io.EOF {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{{0x40}, {0}, {0, 0x80, 0}, {0, 2, 1}, {9, 3, 1}, {0, 7, 1}} {
		if _, err := ReadDatagramCapsule(bytes.NewReader(bad), dst[:]); err != io.ErrUnexpectedEOF {
			t.Errorf("%x: %v", bad, err)
		}
	}
}

func TestCapsuleMetadata(t *testing.T) {
	for _, values := range [][]string{{"?0"}, {"1"}, {"?1", "?1"}, {"?1, ?1"}, {"invalid"}} {
		if CapsuleProtocol(http.Header{"Capsule-Protocol": values}) {
			t.Error(values)
		}
	}
	r, _ := http.NewRequest("CONNECT", "https://example.org/echo", nil)
	r.Header.Set("Capsule-Protocol", "?1;unknown=1")
	if !CapsuleProtocol(r.Header) {
		t.Fatal("ignoring unknown parameters failed")
	}
	if _, err := requestFields(r); err == nil {
		t.Fatal("ordinary CONNECT")
	}
	r, _ = WithConnectProtocol(r, "echo")
	fields, err := requestFields(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeRequest(append(fields, qpack.HeaderField{Name: "content-type", Value: "text/plain"})); err == nil {
		t.Fatal("Content-Type")
	}
	for _, status := range []string{"204", "205", "206", "400"} {
		if _, err := decodeResponse(r, []qpack.HeaderField{{Name: ":status", Value: status}, {Name: "capsule-protocol", Value: "?1"}}); err == nil {
			t.Fatal(status)
		}
	}
	if _, err := decodeResponse(r, []qpack.HeaderField{{Name: ":status", Value: "200"}, {Name: "content-length", Value: "42"}}); err == nil {
		t.Fatal("Content-Length")
	}
	if _, err := decodeResponse(r, []qpack.HeaderField{{Name: ":status", Value: "403"}, {Name: "content-type", Value: "text/plain"}}); err != nil {
		t.Fatal(err)
	}
}

func TestDatagramCapsulesAcrossHTTP3DataFrames(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	defer cancel()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !CapsuleProtocol(r.Header) || ConnectProtocol(r) != "echo" {
			http.Error(w, "missing protocol", 400)
			return
		}
		w.Header().Set("Capsule-Protocol", "?1")
		w.WriteHeader(http.StatusOK)
		var dst [64]byte
		n, err := ReadDatagramCapsule(r.Body, dst[:])
		if err != nil {
			t.Error(err)
			return
		}
		if err = WriteDatagramCapsule(w, dst[:n]); err != nil {
			t.Error(err)
		}
	})
	tr, base := testHTTP3(t, h, func(s *Server) { s.ConnectHandler = h })
	reader, writer := io.Pipe()
	defer writer.Close()
	r, _ := http.NewRequestWithContext(ctx, "CONNECT", base+"/", reader)
	r, _ = WithConnectProtocol(r, "echo")
	r.Header.Set("Capsule-Protocol", "?1")
	resp, err := tr.RoundTrip(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if !CapsuleProtocol(resp.Header) {
		t.Fatal("no capsule response")
	}
	for _, b := range [][]byte{{0}, {4, 't'}, {'e', 's', 't'}} {
		if _, err = writer.Write(b); err != nil {
			t.Fatal(err)
		}
	}
	var dst [8]byte
	if n, err := ReadDatagramCapsule(resp.Body, dst[:]); err != nil || string(dst[:n]) != "test" {
		t.Fatal(dst, n, err)
	}
}
