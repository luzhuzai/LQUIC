package transport

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func deadlineStream(t *testing.T) *Stream {
	t.Helper()
	c := resetConnection()
	c.state = StateEstablished
	c.cfg.MaxDatagramSize = 1200
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	inner, err := c.streamManager.Open(0, true, true)
	if err != nil {
		t.Fatal(err)
	}
	c.streamManager.ExtendReceiveStreamLimit(0, 64)
	return &Stream{conn: c, inner: inner}
}

func TestStreamDeadlinesPreserveDataAndCredit(t *testing.T) {
	s := deadlineStream(t)
	if err := s.inner.Receive(0, []byte("x"), false); err != nil {
		t.Fatal(err)
	}
	if err := s.SetDeadline(time.Now().Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if n, err := s.Read(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	if err := s.SetReadDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(buf); n != 1 || err != nil || buf[0] != 'x' {
		t.Fatal(n, err, buf)
	}
	if n, err := s.Write(buf); n != 0 || !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal(n, err)
	}
	if err := s.SetWriteDeadline(time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Write(buf); n != 1 || err != nil || s.inner.SendOffset() != 1 {
		t.Fatal(n, err)
	}
}

// The first deadline must also affect calls that are already blocked.
// Simulated time lets us check both sides of a deadline without sleeps
// tied to the build host's load.
func TestStreamDeadlinesWakeBlockedOperations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := deadlineStream(t)
		data := bytes.Repeat([]byte("abcd"), 17)
		var written int
		var readErr, writeErr error
		go func() { _, readErr = s.Read(make([]byte, 1)) }()
		go func() { written, writeErr = s.Write(data) }()
		synctest.Wait()
		if off := s.inner.SendOffset(); off != 64 {
			t.Fatalf("expected writer blocked after 64 bytes, got %d", off)
		}
		// Different handles to the same underlying stream must agree.
		other := &Stream{conn: s.conn, inner: s.inner}
		if err := other.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if !errors.Is(readErr, os.ErrDeadlineExceeded) || !errors.Is(writeErr, os.ErrDeadlineExceeded) || written != 64 {
			t.Fatalf("read %v, write %d, %v", readErr, written, writeErr)
		}
		if err := s.SetDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		s.conn.streamManager.UpdateSendStreamLimit(0, 68)
		s.conn.streamManager.UpdateSendLimits(68, 0)
		if n, err := s.Write(data[written:]); err != nil || n != 4 {
			t.Fatal(n, err)
		}
		var accepted []byte
		for _, q := range s.conn.pending {
			if f, ok := q.frame.(wire.StreamFrame); ok {
				accepted = append(accepted, f.Data...)
			}
		}
		if !bytes.Equal(accepted, data) {
			t.Fatalf("partial write duplicated or lost data: %q", accepted)
		}
	})
}

func TestStreamDeadlinesRefreshAndClearWhileWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := deadlineStream(t)
		s.conn.pending = make([]queuedFrame, maxPending)
		if err := s.SetDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		reads, writes := make(chan error, 1), make(chan error, 1)
		go func() { _, err := s.Read(make([]byte, 1)); reads <- err }()
		go func() { _, err := s.Write([]byte("x")); writes <- err }()
		synctest.Wait()
		if err := s.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if err := s.SetWriteDeadline(time.Time{}); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if len(reads)+len(writes) != 0 {
			t.Fatal("superseded deadline fired")
		}
		if err := s.inner.Receive(0, []byte("y"), false); err != nil {
			t.Fatal(err)
		}
		if err := <-reads; err != nil {
			t.Fatal(err)
		}
		// A full packet queue can block Write before reserving any credit.
		if err := s.SetWriteDeadline(time.Now()); err != nil {
			t.Fatal(err)
		}
		if err := <-writes; !errors.Is(err, os.ErrDeadlineExceeded) || s.inner.SendOffset() != 0 {
			t.Fatal(err, s.inner.SendOffset())
		}
	})
}
