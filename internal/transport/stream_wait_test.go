package transport

import (
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
)

func TestStreamWaitAccounting(t *testing.T) {
	const delay = 3 * time.Millisecond
	grant := func(s *Stream) error {
		c := s.conn
		c.mu.Lock()
		defer c.mu.Unlock()
		c.streamManager.UpdateSendLimits(65, 65)
		c.streamManager.UpdateSendStreamLimit(s.ID(), 65)
		c.signalActivityLocked()
		return nil
	}
	// Draining wakes stream subscribers before closing the connection
	// channel. Exercise each wake source separately.
	shutdown := func(drain bool) func(*Stream) error {
		return func(s *Stream) error {
			c := s.conn
			c.mu.Lock()
			defer c.mu.Unlock()
			c.closeErr = io.ErrClosedPipe
			if drain {
				c.enterDrainingLocked(time.Now())
			} else {
				c.finishClosedLocked()
			}
			return nil
		}
	}
	for _, tc := range []struct {
		name  string
		write bool
		n     int
		err   error
		wake  func(*Stream) error
	}{
		{"data", false, 1, nil, func(s *Stream) error { return s.inner.Receive(0, []byte("x"), true) }},
		{"credit", true, 65, nil, grant},
		{"read-cancel", false, 0, streams.ErrStreamReset, func(s *Stream) error { return s.CancelRead(1) }},
		{"write-cancel", true, 64, streams.ErrStreamClosed, func(s *Stream) error { return s.CancelWrite(1) }},
		{"stop-sending", true, 64, streams.ErrStopped, func(s *Stream) error { return s.inner.StopSending(1) }},
		{"read-close", false, 0, io.ErrClosedPipe, shutdown(false)},
		{"write-close", true, 64, io.ErrClosedPipe, shutdown(false)},
		{"read-drain", false, 0, io.ErrClosedPipe, shutdown(true)},
		{"write-drain", true, 64, io.ErrClosedPipe, shutdown(true)},
		{"read-deadline", false, 0, os.ErrDeadlineExceeded, nil},
		{"write-deadline", true, 64, os.ErrDeadlineExceeded, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, _ := queuedStream(t, 64)
				if tc.wake == nil {
					if err := s.SetDeadline(time.Now().Add(delay)); err != nil {
						t.Fatal(err)
					}
				} else {
					go func() {
						time.Sleep(delay)
						if err := tc.wake(s); err != nil {
							t.Error(err)
						}
					}()
				}
				var n int
				var err error
				if tc.write {
					n, err = s.WriteFinal(make([]byte, 65))
				} else {
					n, err = s.Read(make([]byte, 1))
				}
				if n != tc.n || !errors.Is(err, tc.err) {
					t.Fatalf("got (%d, %v), want (%d, %v)", n, err, tc.n, tc.err)
				}
				perf := s.conn.Stats().Performance
				var read, write DurationHistogram
				if tc.write {
					write.record(delay)
				} else {
					read.record(delay)
				}
				if perf.ReadWait != read || perf.WriteWait != write {
					t.Fatalf("expected a single %v wait, got read %+v, write %+v", delay, perf.ReadWait, perf.WriteWait)
				}
			})
		})
	}
}
