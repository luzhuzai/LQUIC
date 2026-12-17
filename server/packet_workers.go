package server

import (
	"context"
	"hash/maphash"
	"sync"

	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

// A connection stays on its original worker across CID rotations, preferred
// addresses, NAT rebinding and multipath. Only this worker calls Next.
type packetWorker struct {
	sendMu    sync.Mutex // Shutdown can also flush while the worker is active.
	sender    transport.UDPSender[writeRoute]
	scheduler *transport.Scheduler
	input     chan udpInput
}

func (s *Server) initWorkers() {
	s.workers = make([]packetWorker, max(1, s.config.PacketWorkers))
	if len(s.workers) > 1 {
		s.workerSeed = maphash.MakeSeed()
	}
	for i := range s.workers {
		s.workers[i] = packetWorker{scheduler: transport.NewScheduler(), input: make(chan udpInput, 64)}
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

// WorkerQueueDrops counts datagrams discarded by full worker queues since
// Start. It excludes socket and network losses and is zero in single-worker mode.
func (s *Server) WorkerQueueDrops() uint64 { return s.workerDrops.Load() }

// A blocked TLS callback or a hot connection on one worker must not stop
// the socket reader from serving the other workers. Keep FIFO order among
// the accepted packets. The reader retains the buffer only on a drop.
func (s *Server) dispatch(in udpInput) {
	select {
	case s.workerFor(in.buffer).input <- in:
	default:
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
			udpio.ReleaseDatagram(in.buffer)
		}
	}
}
