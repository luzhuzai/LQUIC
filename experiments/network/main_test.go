package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type memoryStream struct {
	in  io.Reader
	out bytes.Buffer
}

func (s *memoryStream) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *memoryStream) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *memoryStream) Close() error                { return nil }

func TestVerifiedUpload(t *testing.T) {
	want := make([]byte, 32<<10)
	receiptOK := receipt{Bytes: int64(len(want)), Digest: sha256.Sum256(want)}
	for i := range 3 {
		r := receiptOK
		switch i {
		case 1:
			r.Bytes++
		case 2:
			r.Digest[0]++
		}
		response, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		s := &memoryStream{in: bytes.NewReader(response)}
		_, _, err = upload(s, 0) // exactly one chunk
		if (i == 0) != (err == nil) || !bytes.Equal(s.out.Bytes(), want) {
			t.Fatalf("case %d error=%v bytes=%d", i, err, s.out.Len())
		}
	}
}

func TestReceiver(t *testing.T) {
	host := machine{OS: "linux"}
	in := []byte("a tiny upload")
	var streams []*memoryStream
	err := receive(t.Context(), func(context.Context) (io.ReadWriteCloser, error) {
		s := &memoryStream{in: bytes.NewReader(in)}
		streams = append(streams, s)
		return s, nil
	}, host)
	if err != nil || len(streams) != 2 {
		t.Fatalf("streams=%d err=%v", len(streams), err)
	}
	want := receipt{host, int64(len(in)), sha256.Sum256(in)}
	for _, s := range streams {
		var got receipt
		if err := json.Unmarshal(s.out.Bytes(), &got); err != nil || got != want {
			t.Fatalf("receipt=%v err=%v", got, err)
		}
	}
}

func TestRelay(t *testing.T) {
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	deadline := time.Now().Add(2 * time.Second)
	dst.SetDeadline(deadline)
	cfg := config{addr: dst.LocalAddr().(*net.UDPAddr).AddrPort(), seed: 9369, delay: 2 * time.Millisecond}
	addr, finish, err := relay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	src, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	src.SetDeadline(deadline)
	start := time.Now()
	if _, err := src.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	var buf [16]byte
	n, peer, err := dst.ReadFromUDPAddrPort(buf[:])
	if err != nil || string(buf[:n]) != "hello" || time.Since(start) < cfg.delay {
		t.Fatalf("forwarding failed: data=%q err=%v", buf[:n], err)
	}
	if _, err := dst.WriteToUDPAddrPort([]byte("reply"), peer); err != nil {
		t.Fatal(err)
	}
	n, err = src.Read(buf[:])
	if err != nil || string(buf[:n]) != "reply" {
		t.Fatalf("reply=%q err=%v", buf[:n], err)
	}
	if stats, err := finish(); err != nil || stats.Upstream != 1 || stats.Dropped != 0 || stats.Forwarded != 1 || stats.Downstream != 1 || stats.MinDelay < cfg.delay {
		t.Fatalf("stats=%v err=%v", stats, err)
	}
}

func TestHandshakeTrace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "endpoint.sqlog")
	trace, err := newTrace(path)
	if err != nil {
		t.Fatal(err)
	}
	h := trace.recorder.StartTrace(true)
	h.State("handshake_completed")
	if err := trace.finish(); err != nil {
		t.Fatal(err)
	}
	h.State("post_handshake")
	if err := trace.finish(); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(b, []byte("handshake_completed")) || bytes.Contains(b, []byte("post_handshake")) {
		t.Fatalf("trace contents %q err %v", b, err)
	}
	if _, err := newTrace(path); err == nil {
		t.Fatal("replaced an existing file")
	}
}

// Closing a successful client must not bypass the delay queue and turn
// a final ACK or CONNECTION_CLOSE into an extra unseeded loss.
func TestRelayDrainsAfterClientClose(t *testing.T) {
	dst, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	cfg := config{addr: dst.LocalAddr().(*net.UDPAddr).AddrPort(), delay: 25 * time.Millisecond}
	addr, finish, err := relay(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer finish()
	src, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(addr))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"ack", "close"} {
		if _, err = src.Write([]byte(p)); err != nil {
			src.Close()
			t.Fatal(err)
		}
	}
	if err = src.Close(); err != nil {
		t.Fatal(err)
	}
	counts, err := finish()
	if err != nil || counts.Upstream != 2 || counts.Forwarded != 2 || counts.Dropped != 0 || counts.MinDelay < cfg.delay {
		t.Fatalf("drain counts=%+v error=%v", counts, err)
	}
	if err = dst.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"ack", "close"} {
		var buf [32]byte
		n, e := dst.Read(buf[:])
		if e != nil || string(buf[:n]) != p {
			t.Fatalf("want %q, got %q, error=%v", p, buf[:n], e)
		}
	}
}
