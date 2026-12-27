package transport

import (
	"crypto/tls"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/streams"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
)

func idleStream(t *testing.T, grant uint64) (*Stream, *Scheduler) {
	t.Helper()
	st, s := queuedStream(t, grant)
	c := st.conn
	c.handshakeConfirmed = true
	ps := &c.spaces[2]
	ps.record(1, time.Now())
	ps.scheduleAck(time.Now(), false, 10*time.Millisecond)
	s.Rearm(c)
	if ready, _, timer := s.Next(time.Now()); ready != nil || timer == nil {
		t.Fatal("missing delayed ACK")
	}
	return st, s
}

func TestShortTurnCarriesDelayedAck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, s := idleStream(t, 4096)
		c := st.conn
		calls := 0
		s.TryDispatch = func(conn *Connection, key string, st *Stream) bool {
			calls++
			if conn != c || key != "owner" {
				t.Fatal("wrong owner")
			}
			_, batch, ok := s.TryCompose(conn, st)
			if !ok || len(batch) != 1 || len(batch[0].Data) == 0 {
				t.Fatalf("composed %d packets, accepted %v", len(batch), ok)
			}
			s.FinishDispatch(c, batch)
			return true
		}
		if n, err := TryWriteFinal(st, []byte("test")); n != 4 || err != nil {
			t.Fatal(n, err)
		}
		if calls != 1 || c.spaces[2].ackPending || c.spaces[2].next != 1 || len(c.pending) != 0 || len(c.out) != 0 {
			t.Fatalf("calls=%d, ack pending=%v, sent=%d", calls, c.spaces[2].ackPending, c.spaces[2].next)
		}
		if ready, _, _ := s.Next(time.Now()); ready != nil {
			t.Fatal("duplicate scheduled write")
		}
		if c.recovery.BytesInFlight() == 0 {
			t.Fatal("transmission escaped recovery")
		}
		ackManagedPacket(t, c, 0)
		if c.recovery.BytesInFlight() != 0 {
			t.Fatal("acknowledged packet retained")
		}
	})
}

func TestShortTurnFallback(t *testing.T) {
	for _, mode := range []string{"busy", "locked", "expired", "queued", "detached", "partial", "multi", "nonfinal", "multipath", "migration", "pacing", "trace", "draining", "handshake", "replay"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				credit := uint64(4096)
				if mode == "partial" {
					credit = 64
				}
				st, s := idleStream(t, credit)
				c := st.conn
				calls := 0
				s.TryDispatch = func(conn *Connection, _ string, st *Stream) bool {
					calls++
					switch mode {
					case "busy":
						return false
					case "detached":
						s.Detach(c)
					case "multipath":
						c.mp = &multiState{}
					case "migration":
						c.paths.candidate = &pathValidation{}
					case "pacing":
						c.pacingDue = time.Now().Add(time.Second)
					case "trace":
						c.cfg.StreamTrace = func(StreamEvent) {}
					case "draining":
						c.enterDrainingLocked(time.Now())
					case "replay":
						c.earlyCount = 1
					case "handshake":
						c.handshakeConfirmed = false
					case "expired":
						time.Sleep(10 * time.Millisecond)
					}
					if _, _, ok := s.TryCompose(conn, st); ok {
						t.Fatal("busy turn was taken")
					}
					return false
				}
				var n int
				var err error
				switch mode {
				case "nonfinal":
					n, err = TryWritePrefix(st, []byte("test"))
				case "partial":
					n, err = TryWriteFinal(st, make([]byte, 65))
				case "multi":
					n, err = st.WriteFinal(make([]byte, 1400))
				case "locked":
					c.mu.Lock()
					n, err = st.WriteFinal([]byte("test"))
					c.mu.Unlock()
				case "queued":
					if _, err = st.Write([]byte("one")); err != nil {
						t.Fatal(err)
					}
					n, err = st.WriteFinal([]byte("test"))
				default:
					n, err = TryWriteFinal(st, []byte("test"))
				}
				if err != nil || n == 0 {
					t.Fatal(n, err)
				}
				want := 0
				switch mode {
				case "busy", "detached", "expired", "multipath", "migration", "pacing", "trace", "draining", "handshake", "replay":
					want = 1
				}
				if calls != want {
					t.Fatalf("got %d calls, want %d", calls, want)
				}
				if mode == "draining" {
					if len(c.pending) != 0 || c.writes.Enabled() || len(c.out) != 0 {
						t.Fatal("publication survived draining")
					}
					return
				}
				if mode == "detached" {
					if len(c.pending) != 1 || c.writes.Enabled() {
						t.Fatal("detach lost the published frame")
					}
					return
				}
				if ready, _, _ := s.Next(time.Now()); ready != c {
					t.Fatal("missing scheduler wake after fallback")
				}
				c.drainWritesLocked()
				if len(c.pending) == 0 {
					t.Fatal("nothing to send")
				}
				last := mustStream(c.pending[len(c.pending)-1].frame)
				if last.Fin != (mode != "partial" && mode != "nonfinal") {
					t.Fatal("changed FIN")
				}
				if last.Fin {
					if _, e := st.Write([]byte("late")); e != streams.ErrStreamClosed {
						t.Fatal("write after FIN", e)
					}
				}
			})
		})
	}
}

func TestShortTurnWorkerOwnsClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		st, s := idleStream(t, 4096)
		c := st.conn
		tc, _, err := tlsquic.NewClient(&tls.Config{ServerName: "localhost"}, []byte("server01"))
		if err != nil {
			t.Fatal(err)
		}
		c.tls = tc
		failed := errors.New("UDP write failed")
		s.TryDispatch = func(c *Connection, _ string, st *Stream) bool {
			_, batch, ok := s.TryCompose(c, st)
			if !ok {
				t.Fatal("idle turn was not accepted")
			}
			c.Close(failed)
			s.FinishDispatch(c, batch)
			return true
		}
		if n, err := st.WriteFinal([]byte("test")); n != 4 || err != nil {
			t.Fatal(n, err)
		}
		if c.State() != StateClosed || !errors.Is(c.Err(), failed) {
			t.Fatal("missing socket error")
		}
		if ready, _, _ := s.Next(time.Now()); ready != c {
			t.Fatal("closed connection stranded")
		}
	})
}

// A second producer can join the ready list before the handoff, or
// publish after detachment but before the syscall finishes. In both
// orderings the original worker must see exactly the remaining frames.
func TestShortTurnConcurrentPublish(t *testing.T) {
	for _, phase := range []string{"before", "after"} {
		t.Run(phase, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				a, s := idleStream(t, 4096)
				c := a.conn
				inner, err := c.streamManager.Open(4, true, true)
				if err != nil {
					t.Fatal(err)
				}
				b := &Stream{c, inner}
				start, complete := make(chan struct{}), make(chan error)
				go func() {
					<-start
					_, err := b.WriteFinal([]byte("two"))
					complete <- err
				}()
				sendOther := func() {
					close(start)
					if err := <-complete; err != nil {
						t.Fatal(err)
					}
				}
				s.TryDispatch = func(c *Connection, _ string, st *Stream) bool {
					if st != a {
						return false
					}
					if phase == "before" {
						sendOther()
					}
					_, batch, ok := s.TryCompose(c, st)
					if phase == "before" {
						if ok {
							t.Fatal("competing stream dispatched from writer")
						}
						return false
					}
					if !ok || len(batch) != 1 {
						t.Fatal("idle turn declined")
					}
					sendOther()
					s.FinishDispatch(c, batch)
					return true
				}
				if n, err := a.WriteFinal([]byte("one")); n != 3 || err != nil {
					t.Fatal(n, err)
				}
				if ready, _, _ := s.Next(time.Now()); ready != c {
					t.Fatal("concurrent wake was lost")
				}
				c.drainWritesLocked()
				want := 2
				if phase == "after" {
					want = 1
				}
				if len(c.pending) != want || mustStream(c.pending[want-1].frame).StreamID != b.ID() {
					t.Fatalf("pending=%d, want %d with second stream last", len(c.pending), want)
				}
			})
		})
	}
}

// A descheduled first producer must not hold up any later producer.
// Consume both frames before allowing the old claim to resume.
func TestShortTurnPreemptedWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		a, s := idleStream(t, 4096)
		c := a.conn
		inner, err := c.streamManager.Open(4, true, true)
		if err != nil {
			t.Fatal(err)
		}
		b := &Stream{c, inner}
		claimed, resume := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		s.TryDispatch = func(_ *Connection, _ string, st *Stream) bool {
			if st == a {
				close(claimed)
				<-resume
			}
			return false
		}
		go func() {
			_, err := a.WriteFinal([]byte("one"))
			done <- err
		}()
		<-claimed
		_, err = b.WriteFinal([]byte("two"))
		ready, _, _ := s.Next(time.Now())
		c.drainWritesLocked()
		close(resume)
		if e := <-done; e != nil || err != nil {
			t.Fatal(e, err)
		}
		if ready != c || len(c.pending) != 2 {
			t.Fatal("second writer did not wake the worker before first resumed")
		}
		if next, _, _ := s.Next(time.Now()); next != nil {
			t.Fatal("stale claim woke an empty queue")
		}
	})
}
