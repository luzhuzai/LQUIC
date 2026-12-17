package transport

import (
	"errors"
	"net"
	"syscall"
	"time"

	"github.com/luzhuzai/LQUIC/internal/udpio"
)

// A route is a snapshot of an endpoint's destination and error policy.
// A retired path can return a nil socket and nil error to discard its batch.
type udpRoute interface {
	Destination(Path) (*udpio.Socket, *net.UDPAddr, error)
	WriteError(*Connection, Path, error) error
}

// UDPSender is owned by one protocol worker. Enqueued jobs own the whole
// backing array until the last write, even on a partial send or an error.
type UDPSender[R udpRoute] struct {
	queue udpio.SendQueue[udpBatch[R]]
}

type udpBatch[R udpRoute] struct {
	conn  *Connection
	route R
	batch []OutboundDatagram
	next  int
}

// Submit returns the buffers still owned by the caller for Scheduler.Finish
// or ReleaseBatch. Neither blocking UDP writes nor socket callbacks run
// under the transport lock.
func (s *UDPSender[R]) Submit(c *Connection, route R, packets []OutboundDatagram) []OutboundDatagram {
	if len(packets) == 0 {
		return packets
	}
	b := udpBatch[R]{conn: c, route: route, batch: packets}
	if !s.queue.Async(len(packets)) && b.write(true) {
		return packets
	}
	s.queue.Enqueue(b)
	return nil
}

func (s *UDPSender[R]) Pending() bool { return s.queue.Pending() }
func (s *UDPSender[R]) Stop()         { s.queue.Stop() }

func (b udpBatch[R]) Send() {
	b.write(false)
	ReleaseBatch(b.conn, b.batch)
}

// write returns false only for a nonblocking attempt that needs a retry.
func (b *udpBatch[R]) write(try bool) bool {
	c := b.conn
	for b.next < len(b.batch) {
		// A peer close or a previous writer failure can race a drain.
		// Only the closing state may still send CONNECTION_CLOSE.
		select {
		case <-c.Done():
			if c.State() >= StateDraining {
				return true
			}
			if !b.batch[b.next].closing {
				b.next++
				continue
			}
		default:
		}
		packets := b.batch[b.next:]
		path, mark := packets[0].Path, packets[0].ECN
		socket, addr, err := b.route.Destination(path)
		if err != nil {
			c.Close(err)
			break
		}
		var storage [32][]byte
		group := storage[:0]
		for i := 0; i < len(packets) && i < len(storage) && packets[i].Path == path && packets[i].ECN == mark && packets[i].closing == packets[0].closing; i++ {
			group = append(group, packets[i].Data)
		}
		if socket == nil {
			b.next += len(group)
			continue
		}
		var sent func(int, int)
		if c.StreamTraceEnabled() {
			sent = func(i, j int) { RecordDatagramsSent(packets[i:j]) }
		}
		var start time.Time
		if c.PerformanceEnabled() {
			start = time.Now()
		}
		done, err := socket.WriteBatchObserved(group, addr, mark, try, sent)
		if !start.IsZero() {
			c.RecordSocketWrite(time.Since(start))
		}
		if err != nil {
			if try && errors.Is(err, syscall.EAGAIN) {
				b.next += done
				return false
			}
			if errors.Is(err, syscall.EMSGSIZE) && done < len(group) && c.PacketTooLarge(path, len(group[done])) {
				b.next += done + 1
				continue
			}
			if fatal := b.route.WriteError(c, path, err); fatal != nil {
				c.Close(fatal)
				break
			}
		}
		b.next += len(group)
	}
	return true
}
