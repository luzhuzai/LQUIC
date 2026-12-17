package qlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

type blockedWriter struct{ started, resume chan struct{} }

func (w *blockedWriter) Write(b []byte) (int, error) {
	select {
	case <-w.started:
	default:
		close(w.started)
	}
	<-w.resume
	return len(b), nil
}

func TestSlowWriter(t *testing.T) {
	w := &blockedWriter{make(chan struct{}), make(chan struct{})}
	r, err := New(w, 1)
	if err != nil {
		t.Fatal(err)
	}
	tr := r.StartTrace(true)
	<-w.started
	done := make(chan struct{})
	go func() {
		tr.Packet("transport:packet_sent", "1RTT", 55, 1, 1234)
		tr.State("closed")
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		close(w.resume)
		t.Fatal("producer waited for the writer")
	}
	close(w.resume)
	if err := r.Close(); err != nil || r.Dropped() != 1 {
		t.Fatalf("close %v, dropped %d", err, r.Dropped())
	}
	tr.State("closed")
	if r.Dropped() != 2 {
		t.Fatal("record after Close")
	}
}

type shortWriter struct{}

func (shortWriter) Write([]byte) (int, error) { return 0, nil }
func TestWriteFailure(t *testing.T) {
	if _, err := New(nil, 1); err == nil {
		t.Fatal("nil writer")
	}
	if _, err := New(io.Discard, 0); err == nil {
		t.Fatal("zero capacity")
	}
	r, _ := New(shortWriter{}, 4)
	r.StartTrace(true).State("closing")
	for range 2 {
		if err := r.Close(); !errors.Is(err, io.ErrShortWrite) || r.Dropped() != 2 {
			t.Fatalf("err %v, dropped %d", err, r.Dropped())
		}
	}
}

func TestConcurrentClose(t *testing.T) {
	var buf bytes.Buffer
	r, _ := New(&buf, 128)
	tr := r.StartTrace(false)
	tr.Packet("recovery:packet_lost", "handshake", 0, 3, 1200)
	var group sync.WaitGroup
	for range 10 {
		group.Go(func() {
			r.StartTrace(false).State("closing")
			if err := r.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	group.Wait()
	lines := bytes.Split(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), []byte{'\n'})
	if uint64(len(lines))+r.Dropped() != 23 {
		t.Fatal(len(lines), r.Dropped())
	}
	for _, line := range lines {
		if len(line) < 2 || line[0] != 0x1e || !json.Valid(line[1:]) {
			t.Fatalf("bad record %q", line)
		}
	}
	if !bytes.Contains(lines[2], []byte(`"packet_number":0`)) || !bytes.Contains(lines[2], []byte(`"path_id":3`)) {
		t.Fatalf("loss record %q", lines[2])
	}
}
