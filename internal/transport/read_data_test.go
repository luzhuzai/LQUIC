package transport

import (
	"bytes"
	"errors"
	"io"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
)

func TestReadDataReleasesDestination(t *testing.T) {
	for _, mode := range []string{"success", "timeout", "cancel", "reset", "close", "fin"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := deadlineStream(t)
				s.conn.closed = make(chan struct{})
				buf := make([]byte, streams.MinReadOffer)
				var n int
				var err error
				go func() { n, err = ReadData(s, buf) }()
				synctest.Wait()
				var want error
				switch mode {
				case "success":
					if e := s.inner.Receive(0, []byte("a"), false); e != nil {
						t.Fatal(e)
					}
				case "timeout":
					if e := s.SetReadDeadline(time.Now().Add(time.Second)); e != nil {
						t.Fatal(e)
					}
					time.Sleep(time.Second)
					want = os.ErrDeadlineExceeded
				case "cancel":
					s.inner.CancelRead()
					want = streams.ErrStreamReset
				case "reset":
					if e := s.inner.Reset(1, 42); e != nil {
						t.Fatal(e)
					}
					want = streams.ErrStreamReset
				case "close":
					close(s.conn.closed)
				case "fin":
					if e := s.inner.Receive(0, nil, true); e != nil {
						t.Fatal(e)
					}
					want = io.EOF
				}
				synctest.Wait()
				if mode == "close" {
					if n != 0 || err == nil {
						t.Fatal("expected close error", n, err)
					}
				} else if !errors.Is(err, want) || mode == "success" && (n != 1 || buf[0] != 'a') || mode != "success" && n != 0 {
					t.Fatal("unexpected read result", n, err)
				}
				if mode == "fin" {
					return
				}
				// A receive dispatched before timeout or shutdown can still
				// arrive after the caller has recycled the destination.
				go func() {
					if e := s.inner.Receive(uint64(n), []byte("b"), false); e != nil {
						t.Error(e)
					}
				}()
				clear(buf)
				synctest.Wait()
				if !bytes.Equal(buf, make([]byte, len(buf))) {
					t.Fatal("late receive modified returned destination")
				}
				if mode == "timeout" || mode == "success" {
					if e := s.SetReadDeadline(time.Time{}); e != nil {
						t.Fatal(e)
					}
					if k, e := s.Read(buf); k != 1 || e != nil || buf[0] != 'b' {
						t.Fatal("late data lost", k, e)
					}
				}
			})
		})
	}
}

func TestReadDataMultipleWaiters(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := deadlineStream(t)
		const readers = 4
		results := make(chan byte, readers)
		for range readers {
			go func() {
				buf := make([]byte, streams.MinReadOffer)
				n, err := ReadData(s, buf)
				if n != 1 || err != nil {
					t.Error(n, err)
				}
				results <- buf[0]
				clear(buf)
			}()
		}
		synctest.Wait()
		for i := range readers {
			if err := s.inner.Receive(uint64(i), []byte{byte(i + 1)}, i == readers-1); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
			select {
			case got := <-results:
				if got != byte(i+1) {
					t.Fatalf("got byte %d, expected %d", got, i+1)
				}
			default:
				t.Fatal("missed waiter notification")
			}
		}
	})
}
