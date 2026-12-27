//go:build darwin || linux

package udpio

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
	"golang.org/x/sys/unix"
)

// Nonblocking recvmmsg or recvmsg_x returns all immediately available datagrams,
// up to this limit. Reserve room for full-sized UDP datagrams, including
// non-QUIC traffic. No receive storage stays on a socket sleeping in poll.
const (
	readBatch = 16
	maxUDP    = 65535
)

// Reserve one shared batch in zero-initialized static memory. Short
// datagrams touch just the first pages of each slot, without having to
// allocate and zero a full batch on the heap when the socket starts.
type receiveSlot [maxUDP + 1]byte

var batchStorage [readBatch]receiveSlot

type receiveVector struct {
	headers [readBatch]messageHeader
	iov     [readBatch]unix.Iovec
	addr    [readBatch]unix.RawSockaddrInet4
	control [readBatch][128]byte
	data    []receiveSlot
	owned   *receiveHeads
}

func newReceiveVector(count int) *receiveVector {
	return vectorFor(make([]receiveSlot, count))
}

func vectorFor(storage []receiveSlot) *receiveVector {
	v := &receiveVector{data: storage}
	for i := range v.data {
		v.iov[i].Base = &v.data[i][0]
		v.iov[i].SetLen(maxUDP)
		// The kernel fills lengths, flags and pointed-to bytes on receive.
		// The descriptor pointers stay with the vector for its lifetime.
		h := &v.headers[i]
		h.Name = (*byte)(unsafe.Pointer(&v.addr[i]))
		h.Iov, h.Iovlen = &v.iov[i], 1
		h.Control = &v.control[i][0]
	}
	return v
}

// A connected IPv4 socket has a single peer. Its Linux recvmmsg vector
// can omit the per-message source address and put the normal MTU directly
// in independently recyclable blocks. A second iovec receives the suffix
// of an oversized datagram or GRO aggregate without truncation.
type receiveHeads struct {
	head [readBatch]*[pathDatagramSize]byte
	iov  [readBatch][2]unix.Iovec
}

func (h *receiveHeads) replace(i int) {
	h.head[i] = packetbuf.ReceiveTarget()
	h.iov[i][0].Base = &h.head[i][0]
}

// A constant source avoids a long unaligned clear on a partially filled
// head. Normal path packets have only a short tail to clear.
var emptyReceiveHead [pathDatagramSize]byte

// One process-wide vector. Idle connections retain no private packets,
// and ordinary receives never touch the backing pages for the suffix.
var connectedStorage [readBatch]receiveSlot
var connectedSpare atomic.Pointer[receiveVector]
var connectedInit sync.Once

func connectedVector() *receiveVector {
	connectedInit.Do(func() {
		h := new(receiveHeads)
		v := &receiveVector{data: connectedStorage[:], owned: h}
		for i := range v.data {
			h.replace(i)
			h.iov[i][0].SetLen(pathDatagramSize)
			h.iov[i][1].Base = &v.data[i][pathDatagramSize]
			h.iov[i][1].SetLen(maxUDP - pathDatagramSize)
			v.headers[i].Iov = &h.iov[i][0]
			v.headers[i].Iovlen = 2
			v.headers[i].Control = &v.control[i][0]
		}
		connectedSpare.Store(v)
	})
	if v := connectedSpare.Swap(nil); v != nil {
		return v
	}
	return acquireVector()
}

// Share a full batch across collections. A concurrent reader can still
// make progress with a single full-size datagram while it is in use.
var receiveVectors = sync.Pool{New: func() any { return newReceiveVector(1) }}
var spareVector atomic.Pointer[receiveVector]
var initVector sync.Once

func acquireVector() *receiveVector {
	initVector.Do(func() { spareVector.Store(vectorFor(batchStorage[:])) })
	if v := spareVector.Swap(nil); v != nil {
		return v
	}
	return receiveVectors.Get().(*receiveVector)
}

func releaseVector(v *receiveVector) {
	if v.owned != nil {
		connectedSpare.Store(v)
	} else if len(v.data) == readBatch {
		spareVector.Store(v)
	} else {
		receiveVectors.Put(v)
	}
}

type receivedPacket struct {
	data []byte
	addr *net.UDPAddr
	mark uint8
	err  error
}

type receiver struct {
	inline     [readBatch]receivedPacket
	ready      []receivedPacket
	raw        syscall.RawConn
	read       func(uintptr) bool
	batch      *receiveVector
	pos, count int
	errno      syscall.Errno
	connected  bool
	groSlots   uint8  // zero keeps the full vector on ordinary UDP sockets
	drained    bool   // last nonblocking attempt found an empty socket
	groHold    uint16 // smaller messages needed to forget a large aggregate
}

func (r *receiver) recv(fd uintptr) bool {
	var v *receiveVector
	if r.connected {
		v = connectedVector()
	} else {
		v = acquireVector()
	}
	nameLen := uint32(unix.SizeofSockaddrInet4)
	if v.owned != nil {
		nameLen = 0
	}
	slots := r.vectorWidth(len(v.data))
	for {
		for i := range slots {
			h := &v.headers[i]
			h.Namelen = nameLen
			h.SetControllen(len(v.control[i]))
			h.Flags, h.dataLen = 0, 0
		}
		n, _, err := syscall.RawSyscall6(receiveMany, fd, uintptr(unsafe.Pointer(&v.headers[0])), uintptr(slots), unix.MSG_DONTWAIT, 0, 0)
		runtime.KeepAlive(v)
		if err == syscall.EINTR {
			continue
		}
		r.errno = err
		if err != 0 {
			if err == syscall.EAGAIN {
				r.drained = true
			}
			releaseVector(v)
			return err != syscall.EAGAIN
		}
		if n == 0 || n > uintptr(slots) {
			releaseVector(v)
			r.errno = syscall.EIO
			return true
		}
		r.batch, r.pos, r.count = v, 0, int(n)
		return true
	}
}

// recvmmsg may see a new peer or a very different aggregation ratio
// immediately after a run of ordinary packets. Limit the first burst as
// well as subsequent reads. Keep maxUDP bytes per slot even at the limit.
const (
	baseGROSlots        = readBatch / 4
	maxGROSlots         = readBatch / 2
	groByteBudget       = 2 * (maxUDP + 1)
	burstSlots          = groByteBudget / (maxUDP + 1)
	groRecoveryMessages = 16 * readBatch
)

func (r *receiver) vectorWidth(available int) int {
	if r.groSlots == 0 {
		return available
	}
	// A batch dominated by tiny ACKs can otherwise reopen all slots
	// immediately before the next group of large aggregates. Bound both
	// the kernel scratch pages and the copies waiting for the consumer.
	if r.groHold != 0 {
		// A poller wake after EAGAIN is not evidence of a backlog. Touch
		// only one full-size slot on the first read after a drain.
		if r.drained {
			return min(available, 1)
		}
		available = min(available, burstSlots)
	}
	return min(available, int(r.groSlots), maxGROSlots)
}

// Fan-out bounds the ordinary packet count. A large coalesced read can
// exceed the same memory budget with far fewer packets, so also project
// its observed wire bytes onto the next batch. Leave at least two slots
// to distinguish a full read from a contended one-slot fallback.
func (r *receiver) observeBatch() {
	if r.groSlots == 0 {
		return
	}
	target := maxGROSlots
	r.drained = false
	if r.groHold != 0 {
		r.groHold -= min(r.groHold, uint16(r.count))
	}
	if packets := len(r.ready); packets > r.count {
		target = min(target, max(baseGROSlots, readBatch*r.count/packets))
		bytes, peak := 0, 0
		for i := range r.count {
			n := int(min(r.batch.headers[i].dataLen, maxUDP))
			bytes += n
			peak = max(peak, n)
		}
		// A single large entry can be hidden by short ACKs in the mean.
		// Keep the burst limit while any aggregate consumes at least
		// one slot's share of the byte budget.
		// Count messages, not reads, so polling does not reset the hold.
		if peak >= groByteBudget/maxGROSlots {
			r.groHold = groRecoveryMessages
		}
		if bytes > 0 {
			target = min(target, max(2, groByteBudget*r.count/bytes))
		}
	}
	if target < int(r.groSlots) {
		r.groSlots = uint8(target)
	} else if r.count == int(r.groSlots) && r.count < target {
		r.groSlots++
	}
}

func (s *Socket) setupReceiver() {
	if s.LocalAddr().(*net.UDPAddr).IP.To4() == nil {
		return
	}
	if s.raw != nil {
		s.rx.ready = s.rx.inline[:0]
		s.rx.raw = s.raw
		s.rx.connected = runtime.GOOS == "linux" && s.remote != nil
		if s.gro {
			s.rx.groSlots = burstSlots
		}
		s.rx.read = s.rx.recv
	}
}

func (s *Socket) receive(buf []byte) (int, *net.UDPAddr, uint8, int, error) {
	data, addr, mark, ok, err := s.readVectorDatagram()
	if !ok {
		return s.receiveMsg(buf)
	}
	if err != nil {
		return 0, addr, mark, 0, err
	}
	defer ReleaseDatagram(data)
	if len(data) > len(buf) {
		return 0, addr, mark, 0, io.ErrShortBuffer
	}
	return copy(buf, data), addr, mark, 0, nil
}

func (s *Socket) readVectorDatagram() ([]byte, *net.UDPAddr, uint8, bool, error) {
	r := &s.rx
	if r.raw == nil {
		return nil, nil, 0, false, nil
	}
	if r.pos == len(r.ready) {
		if err := r.raw.Read(r.read); err != nil {
			return nil, nil, 0, true, err
		}
		if r.errno != 0 {
			if unsupported(r.errno) || r.errno == syscall.EMSGSIZE || r.errno == syscall.ENOSYS || r.errno == syscall.EPERM {
				r.raw = nil
				return nil, nil, 0, false, nil
			}
			return nil, nil, 0, true, r.errno
		}
		// Immediately return the shared vector even if the socket is closed
		// or the application stops reading in the middle of a batch.
		r.ready = r.ready[:0]
		inline := cap(r.ready) == readBatch
		for i := 0; i < r.count; i++ {
			r.ready = s.appendVectorPacket(r.ready, r.batch, i)
		}
		r.observeBatch()
		if inline && len(r.ready) > readBatch {
			clear(r.inline[:])
		}
		releaseVector(r.batch)
		r.batch = nil
	}
	p := r.ready[r.pos]
	r.ready[r.pos] = receivedPacket{}
	r.pos++
	return p.data, p.addr, p.mark, true, p.err
}

func (s *Socket) appendVectorPacket(ready []receivedPacket, v *receiveVector, i int) []receivedPacket {
	h := &v.headers[i]
	if h.Flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || uint64(h.Controllen) > uint64(len(v.control[i])) || h.dataLen > maxUDP {
		return append(ready, receivedPacket{err: io.ErrShortBuffer})
	}
	mark, seg := parseControl(v.control[i][:h.Controllen])
	addr := s.remote
	data := v.data[i][:h.dataLen]
	if heads := v.owned; heads != nil {
		first := len(data)
		if seg > 0 {
			first = min(first, seg)
		}
		head := heads.head[i][:]
		var packet []byte
		if first > pathDatagramSize {
			packet = copyOversizedDatagram(head, data[pathDatagramSize:first])
		} else {
			// The first segment can leave with the head. Restore only
			// the bytes from later segments that landed in this iovec.
			if first < len(data) {
				split := min(len(data), pathDatagramSize)
				copy(data[first:split], head[first:split])
			}
			packet = head[:first]
			if first <= shortDatagramSize {
				packet = CopyDatagram(packet)
			} else {
				// Only the copied prefix is initialized by this receive.
				// Once the next GRO segment is safe, erase the unused tail.
				if first < 1024 {
					copy(head[first:], emptyReceiveHead[:])
				} else {
					clear(head[first:])
				}
				heads.replace(i)
			}
		}
		ready = append(ready, receivedPacket{data: packet, addr: addr, mark: mark})
		if first == len(data) {
			return ready
		}
		data = data[first:]
	} else {
		a := &v.addr[i]
		if a.Family != unix.AF_INET || h.Namelen != unix.SizeofSockaddrInet4 {
			return append(ready, receivedPacket{err: syscall.EINVAL})
		}
		ap := netip.AddrPortFrom(netip.AddrFrom4(a.Addr), binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&a.Port))[:]))
		if s.lastRemote == nil || s.lastRemote.AddrPort() != ap {
			s.lastRemote = net.UDPAddrFromAddrPort(ap)
		}
		addr = s.lastRemote
	}
	// Each vector entry may itself be a GRO aggregate. Copy straight
	// into individually owned buffers, preserving a shorter final segment.
	for seg > 0 && len(data) > seg {
		ready = append(ready, receivedPacket{data: CopyDatagram(data[:seg]), addr: addr, mark: mark})
		data = data[seg:]
	}
	return append(ready, receivedPacket{data: CopyDatagram(data), addr: addr, mark: mark})
}
