// Run with npm run trace in website/. Only for the pinned teaching commit.
package transport

import (
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"testing/synctest"
	"time"

	"LQUIC/internal/packetprotection"
	"LQUIC/internal/recovery"
	"LQUIC/internal/streams"
	"LQUIC/internal/tlsquic"
	"LQUIC/internal/wire"
)

type lessonEvent struct {
	Step     string
	TimeMS   int64
	Ranges   []string
	Flight   int
	Pending  int
	Lost     uint64
	Buffered uint64
	Read     string
}

func TestLessonTrace(t *testing.T) {
	for id, mode := range []string{"threshold", "timer", "reorder"} {
		t.Run(mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				must := func(err error) {
					t.Helper()
					if err != nil {
						t.Fatal(err)
					}
				}
				start := time.Now()
				c := resetConnection()
				c.cfg.MaxDatagramSize = 1200
				c.state, c.handshakeConfirmed, c.addressValidated = StateEstablished, true, true
				c.recovery.SetHandshakeConfirmed()
				key := testKey(t, byte(id+1))
				c.keysWrite[tlsquic.LevelApplication] = key
				c.spaces[2].next = 1
				c.largestAcked[2] = -1
				_, err := c.streamManager.Open(0, true, true)
				must(err)
				// Receive half only. Delay selected datagrams and pass ACK frames in memory.
				rx := pnSpace{largest: -1}
				manager := streams.NewManager(streams.Config{ReceiveMaxData: 64, ReceiveMaxStreamData: 64})
				stream, err := manager.Open(0, true, false)
				must(err)
				var events []lessonEvent
				var read string
				record := func(step string) {
					ranges := []string{}
					for _, r := range rx.ranges {
						ranges = append(ranges, fmt.Sprintf("[%d,%d]", r.Smallest, r.Largest))
					}
					events = append(events, lessonEvent{step, time.Since(start).Milliseconds(), ranges, c.recovery.BytesInFlight(), len(c.pending), uint64(c.stats.LostPackets), manager.BufferedBytes(), read})
				}
				packets := map[uint64][]byte{}
				take := func(number uint64) {
					out := c.DrainDatagrams()
					if len(out) != 1 {
						t.Fatalf("PN %d: got %d datagrams", number, len(out))
					}
					packets[number] = out[0]
				}
				const input = "ABCDEFGHIJKL"
				for i := 0; i < len(input); i += 2 {
					n, e := c.SendStream(0, []byte(input[i:i+2]), false)
					must(e)
					if n != 2 {
						t.Fatalf("short write: %d", n)
					}
					must(c.flushLocked())
					take(uint64(i/2 + 1))
				}
				record("sent")
				deliver := func(numbers ...uint64) {
					for _, number := range numbers {
						packet := packets[number]
						_, off, e := wire.ParseHeader(packet, 0)
						must(e)
						n, trunc, e := key.UnprotectHeader(packet, off, false)
						must(e)
						pn, e := packetprotection.ReconstructPacketNumber(trunc, n, rx.largest)
						must(e)
						plain, e := key.Open(pn, packet[:off+n], packet[off+n:])
						must(e)
						frames, e := wire.ParseFrames(plain)
						must(e)
						if pn != number || !rx.record(pn, time.Now()) || len(frames) != 1 {
							t.Fatal(pn, number, frames)
						}
						f := frames[0].(wire.StreamFrame)
						want := (pn - 1) * 2
						if pn == 7 {
							want = 4
						}
						if f.StreamID != 0 || f.Offset != want || string(f.Data) != input[want:want+2] || f.Fin {
							t.Fatal(pn, f)
						}
						must(stream.Receive(f.Offset, f.Data, f.Fin))
						buf := make([]byte, 64)
						n, e = stream.Read(buf)
						if !errors.Is(e, streams.ErrWouldBlock) {
							must(e)
						}
						read += string(buf[:n])
					}
				}
				ack := func() { must(c.handleAckLocked(tlsquic.LevelApplication, 2, c.buildAckLocked(2, &rx), nil)) }
				time.Sleep(80 * time.Millisecond)
				deliver(1, 2, 4, 5)
				ack()
				record("gap")
				if read != "ABCD" || manager.BufferedBytes() != 4 || c.stats.LostPackets != 0 || c.recovery.LossTime(recovery.Application).Sub(start) != 90*time.Millisecond {
					t.Fatal(events, c.recovery.LossTime(recovery.Application))
				}
				if mode == "timer" {
					time.Sleep(9 * time.Millisecond)
					must(c.OnTimer(time.Now()))
					if len(c.DrainDatagrams()) != 0 || c.stats.LostPackets != 0 {
						t.Fatal("unexpected output or loss at 89 ms")
					}
					time.Sleep(time.Millisecond)
					must(c.OnTimer(time.Now()))
					take(7)
					record("alarm")
					deliver(7)
					record("repair")
					deliver(6)
				} else {
					time.Sleep(5 * time.Millisecond)
					if mode == "reorder" {
						deliver(3)
						record("late")
						deliver(6)
					} else {
						deliver(6)
						ack()
						record("threshold")
						if len(c.pending) != 1 {
							t.Fatal(events)
						}
						must(c.flushLocked())
						take(7)
						deliver(7)
						record("repair")
					}
				}
				if mode != "reorder" {
					if c.stats.LostPackets != 1 {
						t.Fatal(events)
					}
					deliver(3)
				} else if c.stats.LostPackets != 0 {
					t.Fatal(events)
				}
				ack()
				record("done")
				if read != input || c.recovery.BytesInFlight() != 0 || manager.BufferedBytes() != 0 || len(c.pending) != 0 {
					t.Fatal(events)
				}
				data, err := json.Marshal(events)
				must(err)
				fmt.Println("TRACE", mode, string(data))
			})
		})
	}
}
