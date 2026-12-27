package server

import (
	"context"
	"hash/maphash"
	"net"
	"sync"
	"sync/atomic"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// A connection stays on its original worker across CID rotations, preferred
// addresses, NAT rebinding and multipath. Only this worker calls Next.
type packetWorker struct {
	sendMu     sync.Mutex // Shutdown can also flush while the worker is active.
	sender     transport.UDPSender[writeRoute]
	scheduler  *transport.Scheduler
	input      chan udpInput
	extraBytes atomic.Int64 // queued capacity above the small-datagram allowance
	extraLimit int64
}

const (
	smallDatagram  = 2 << 10
	maxWorkerSlots = 4096
	maxServerSlots = 16384
)

// In multi-worker mode the socket reader may run for a whole burst before
// another worker gets a turn. Budget one input per expected connection plus
// headroom for hash skew and handshake packets. Cap per-worker and total
// capacity even when the configured connection limit is very large.
func workerInputCapacity(connections, workers int) int {
	if workers <= 1 {
		return 64 // single worker applies backpressure at the reader
	}
	peers := min(maxWorkerSlots, connections/workers)
	return min(maxWorkerSlots, maxServerSlots/workers, max(128, peers+peers/4+64))
}

func (s *Server) initWorkers() {
	s.workers = make([]packetWorker, max(1, s.config.PacketWorkers))
	if len(s.workers) > 1 {
		s.workerSeed = maphash.MakeSeed()
	}
	slots := workerInputCapacity(s.config.MaxConnections, len(s.workers))
	for i := range s.workers {
		w := &s.workers[i]
		w.scheduler = transport.NewScheduler()
		w.scheduler.TryDispatch = func(c *transport.Connection, key string, st *transport.Stream) bool {
			if len(w.input) != 0 || !w.sendMu.TryLock() {
				return false
			}
			defer w.sendMu.Unlock()
			if s.ctx == nil || s.ctx.Err() != nil || w.sender.Pending() || !s.mu.TryLock() {
				return false
			}
			entry := s.active[key]
			s.mu.Unlock()
			if entry.conn != c {
				return false
			}
			active, batch, ok := w.scheduler.TryCompose(c, st)
			if !ok {
				return false
			}
			route := writeRoute{s, active, entry.addr}
			if addrPort(entry.addr) != active.Remote {
				route.addr = net.UDPAddrFromAddrPort(active.Remote)
			}
			batch = w.sender.Submit(c, route, batch)
			w.scheduler.FinishDispatch(c, batch)
			return true
		}
		w.input = make(chan udpInput, slots)
		if len(s.workers) > 1 {
			w.extraLimit = int64(max(64<<10, slots*smallDatagram))
		}
	}
}

// Use only invariant header bytes for dispatch. The owning worker still
// validates the header and authenticates the datagram before using its data.
func (s *Server) workerFor(data []byte) *packetWorker {
	if len(s.workers) == 1 {
		return &s.workers[0]
	}
	offset, size := 1, s.cidLen
	long := len(data) > 0 && data[0]&0x80 != 0
	if long {
		if len(data) < 6 {
			return &s.workers[0]
		}
		offset, size = 6, int(data[5])
	}
	if size > wire.MaxConnectionIDLen || offset+size > len(data) {
		return &s.workers[0]
	}
	cid := data[offset : offset+size]
	s.mu.Lock()
	key, ok := s.routes[string(cid)]
	var owner *packetWorker
	if ok {
		if p := s.active[key].peerState; p != nil {
			owner = p.worker
		}
	}
	s.mu.Unlock()
	if owner != nil {
		return owner
	}
	// A stateless reset can have a random CID. Prefer its unique token
	// owner when known. The transport verifies the token and path.
	if !long && len(data) >= 21 {
		index := s.resetIndex(data[len(data)-16:])
		s.mu.Lock()
		peer := s.resetRoutes[index].single
		s.mu.Unlock()
		if peer != nil && peer.worker != nil {
			return peer.worker
		}
	}
	// Repeated and coalesced Initials can arrive before their routes exist.
	// Use a keyed hash to keep the same DCID on the same queue.
	return &s.workers[maphash.Bytes(s.workerSeed, cid)%uint64(len(s.workers))]
}

// Reserve only the excess over a small datagram, so the common path has no
// atomic byte accounting. The backing array, not the UDP length, owns memory.
// The largest legal packet still fits on a worker with very few slots.
func (w *packetWorker) enqueue(in udpInput) bool {
	extra := int64(cap(in.buffer) - smallDatagram)
	if extra > 0 && w.extraBytes.Add(extra) > w.extraLimit {
		w.extraBytes.Add(-extra)
		return false
	}
	select {
	case w.input <- in:
		return true
	default:
		if extra > 0 {
			w.extraBytes.Add(-extra)
		}
		return false
	}
}

func (w *packetWorker) release(in udpInput) {
	if extra := cap(in.buffer) - smallDatagram; extra > 0 && w.extraLimit > 0 {
		w.extraBytes.Add(-int64(extra))
	}
	udpio.ReleaseDatagram(in.buffer)
}

// WorkerQueueDrops counts datagrams discarded when a worker reaches its packet
// or byte limit since Start. It excludes socket and network losses and is
// zero in single-worker mode.
func (s *Server) WorkerQueueDrops() uint64 { return s.workerDrops.Load() }

// A blocked TLS callback or a hot connection on one worker must not stop
// the socket reader from serving the other workers. Keep FIFO order among
// the accepted packets. The reader retains the buffer only on a drop.
func (s *Server) dispatch(in udpInput) {
	if !s.workerFor(in.buffer).enqueue(in) {
		s.workerDrops.Add(1)
		udpio.ReleaseDatagram(in.buffer)
	}
}

// Keep one reader per UDP socket. Never run concurrent consumers on one
// worker's FIFO or scheduler. Only drain buffered datagrams once both sides
// have stopped, including on read failure and concurrent Close.
func (s *Server) packetLoop(ctx context.Context) {
	defer close(s.done)
	var loops sync.WaitGroup
	for _, socket := range s.sockets {
		loops.Go(func() { s.readPackets(ctx, socket) })
	}
	for i := 1; i < len(s.workers); i++ {
		loops.Go(func() { s.runWorker(ctx, &s.workers[i]) })
	}
	s.runWorker(ctx, &s.workers[0])
	loops.Wait()
	for i := range s.workers {
		input := s.workers[i].input
		close(input)
		for in := range input {
			s.workers[i].release(in)
		}
	}
}
