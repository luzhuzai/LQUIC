package transport

import (
	"bytes"
	"errors"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestStaticPartialWrite(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _ := queuedStream(t, 64)
		snapshot := bytes.Repeat([]byte{0x7c}, 2048)
		if err := s.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		n, err := WriteStatic(s, snapshot)
		if n != 64 || !errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatal(n, err)
		}
		s.conn.drainWritesLocked()
		f := mustStream(s.conn.pending[len(s.conn.pending)-1].frame)
		if len(f.Data) != n || cap(f.Data) != n || &f.Data[0] != &snapshot[0] || f.Fin {
			t.Fatal("expected bounded view of the admitted prefix")
		}
	})
}

func TestStaticMixedWrites(t *testing.T) {
	s, _ := queuedStream(t, 1<<20)
	snapshot := bytes.Repeat([]byte{0xa0}, 2048)
	suffix := bytes.Repeat([]byte{0x33}, 128)
	want := append(bytes.Clone(snapshot[:512]), suffix...)
	if _, err := WriteStatic(s, snapshot[:512]); err != nil {
		t.Fatal(err)
	}
	if _, err := s.WriteFinal(suffix); err != nil {
		t.Fatal(err)
	}
	clear(suffix)
	s.conn.drainWritesLocked()
	f := mustStream(s.conn.pending[0].frame)
	if !f.Fin || !bytes.Equal(f.Data, want) || !bytes.Equal(snapshot, bytes.Repeat([]byte{0xa0}, 2048)) {
		t.Fatal("tail extension changed source or retained caller buffer")
	}
}

func TestStaticRecovery(t *testing.T) {
	for _, mode := range []string{"probe", "lost", "reset"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s, _ := queuedStream(t, 1<<20)
				c := s.conn
				c.handshakeConfirmed = true
				snapshot := bytes.Repeat([]byte{0x85}, 2048)
				if n, err := WriteStatic(s, snapshot[:1024]); err != nil || n != 1024 {
					t.Fatal(n, err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if err := c.flushLocked(); err != nil {
					t.Fatal(err)
				}
				check := func(number uint64, size int, fin bool) {
					t.Helper()
					p, ok := c.recovery.ProbePacket(recovery.Application)
					if !ok || len(p.Frames.Values()) != 1 || p.Number != number {
						t.Fatal("missing transmission", number)
					}
					f := mustStream(p.Frames.Values()[0])
					if f.Fin != fin || len(f.Data) != size || &f.Data[0] != &snapshot[0] {
						t.Fatal("expected immutable view", number, size, f.Fin, len(f.Data))
					}
				}
				check(0, 1024, true)
				switch mode {
				case "probe":
					if err := c.sendPTOProbeLocked(2); err != nil {
						t.Fatal(err)
					}
					ackManagedPacket(t, c, 0)
					check(1, 1024, true)
					ackManagedPacket(t, c, 1)
				case "lost":
					for range 3 {
						if err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PingFrame{}}, false, c.paths.active, true); err != nil {
							t.Fatal(err)
						}
					}
					ackManagedPacket(t, c, 3)
					if err := c.flushLocked(); err != nil {
						t.Fatal(err)
					}
					ackManagedPacket(t, c, 0)
					check(4, 1024, true)
					ackManagedPacket(t, c, 4)
				case "reset":
					keep := uint64(577)
					if err := c.resetSendLocked(s.inner, 9, &keep); err != nil {
						t.Fatal(err)
					}
					check(0, int(keep), false)
					ackManagedPacket(t, c, 0)
				}
				if !bytes.Equal(snapshot, bytes.Repeat([]byte{0x85}, 2048)) {
					t.Fatal("recovery changed snapshot contents")
				}
			})
		})
	}
}

func TestStaticMTUFallback(t *testing.T) {
	s, _ := queuedStream(t, 1<<20)
	c := s.conn
	snapshot := bytes.Repeat([]byte{0x94}, 2048)
	c.writes.UpdatePayload(4096)
	if _, err := WriteStatic(s, snapshot); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	c.drainWritesLocked()
	if len(c.pending) != 1 {
		t.Fatal("expected a single queued message")
	}
	c.fitStreamLocked(0)
	if len(c.pending) != 2 {
		t.Fatal("expected a split on the smaller path")
	}
	a, b := mustStream(c.pending[0].frame), mustStream(c.pending[1].frame)
	cut := len(a.Data)
	if a.Fin || !b.Fin || b.Offset != uint64(cut) || cut+len(b.Data) != len(snapshot) || &a.Data[0] != &snapshot[0] || &b.Data[0] != &snapshot[cut] {
		t.Fatal("path fallback damaged snapshot views or FIN")
	}
}
