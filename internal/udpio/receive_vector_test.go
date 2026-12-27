//go:build darwin || linux

package udpio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func TestReceiveVectorStorage(t *testing.T) {
	shared := acquireVector()
	defer releaseVector(shared)
	parallel := acquireVector()
	defer releaseVector(parallel)
	if len(shared.data) != readBatch || &shared.data[0] != &batchStorage[0] {
		t.Fatal("expected one shared full batch")
	}
	if len(parallel.data) != 1 {
		t.Fatal("concurrent read allocated a second batch")
	}
	for i := range shared.data {
		if shared.iov[i].Base != &shared.data[i][0] || shared.iov[i].Len != maxUDP {
			t.Fatal("wrong slot or UDP capacity", i)
		}
		if shared.iov[i].Base == parallel.iov[0].Base {
			t.Fatal("concurrent reads share a buffer")
		}
	}
}

func TestReceiveVectorIsolatesPeersAndDatagrams(t *testing.T) {
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	rx := New(srv)
	var peers [2]*Socket
	for i := range peers {
		c, err := net.DialUDP("udp4", nil, srv.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		peers[i] = New(c)
	}
	for _, fallback := range []bool{false, true} {
		if fallback {
			rx.rx.raw = nil
		}
		if err = rx.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		// A short application buffer consumes just that datagram.
		sizes := []int{8, 4096, 0, 13, 18, 25, 3100, 1, 67, 35, 1200}
		for i, size := range sizes {
			if n, err := peers[i%2].WriteToUDP(bytes.Repeat([]byte{byte(i)}, size), nil, uint8(1+i%2)); err != nil || n != size {
				t.Fatal(n, err)
			}
		}
		var buf [4096]byte
		var first *net.UDPAddr
		for i, size := range sizes {
			b := buf[:]
			if i == 1 {
				b = b[:12]
			}
			n, addr, mark, e := rx.ReadFromUDP(b)
			if i == 1 {
				if !errors.Is(e, io.ErrShortBuffer) {
					t.Fatal(e)
				}
				continue
			}
			if e != nil || n != size || !bytes.Equal(b[:n], bytes.Repeat([]byte{byte(i)}, size)) {
				t.Fatalf("packet %d: %v, n=%d", i, e, n)
			}
			if addr.String() != peers[i%2].LocalAddr().String() {
				t.Fatal(i, addr)
			}
			if size > 0 && rx.CanECN() && peers[i%2].CanECN() && mark != uint8(1+i%2) {
				t.Fatal(i, mark)
			}
			if i == 0 {
				first = addr
			}
		}
		if first.String() != peers[0].LocalAddr().String() {
			t.Fatal("reused address was mutated")
		}
		if rx.rx.batch != nil {
			t.Fatal("empty batch retained")
		}
		if err = rx.SetReadDeadline(time.Now().Add(time.Millisecond)); err != nil {
			t.Fatal(err)
		}
		if _, _, _, e := rx.ReadFromUDP(buf[:]); !errors.Is(e, os.ErrDeadlineExceeded) {
			t.Fatal(e)
		}
	}
}

func TestConnectedVectorOwnsOnlyReturnedPackets(t *testing.T) {
	v := connectedVector()
	defer releaseVector(v)
	if v.owned == nil || len(v.data) != readBatch {
		t.Fatal("missing shared connected storage")
	}
	other := connectedVector()
	defer releaseVector(other)
	if other == v || other.owned != nil || &other.data[0] == &v.data[0] {
		t.Fatal("busy reader did not get separate storage")
	}
	s := &Socket{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}}
	var held []receivedPacket
	sizes := []int{0, shortDatagramSize, shortDatagramSize + 1, 1200, pathDatagramSize, pathDatagramSize + 1, datagramSize, datagramSize + 1, largeDatagramSize, largeDatagramSize + 1, maxUDP}
	for i, n := range sizes {
		// Simulate the kernel filling the same slot while earlier
		// datagrams are still queued for the connection.
		h := &v.headers[0]
		b := &v.owned.iov[0]
		old := v.owned.head[0]
		if h.Iov != &b[0] || h.Iovlen != 2 || h.Name != nil ||
			b[0].Base != &old[0] || b[0].Len != pathDatagramSize ||
			b[1].Base != &v.data[0][pathDatagramSize] || b[1].Len != maxUDP-pathDatagramSize {
			t.Fatal("incorrect receive vector layout")
		}
		data := bytes.Repeat([]byte{byte(i + 1)}, n)
		copied := copy(old[:], data)
		copy(v.data[0][pathDatagramSize:], data[copied:])
		h.SetControllen(0)
		h.Flags = 0
		setVectorLength(&h.dataLen, n)
		held = s.appendVectorPacket(held, v, 0)
		if len(held) != i+1 {
			t.Fatal("unexpected split")
		}
		direct := n > shortDatagramSize && n <= pathDatagramSize
		if (old != v.owned.head[0]) != direct || (n > 0 && &held[i].data[0] == &old[0]) != direct {
			t.Fatalf("unexpected buffer transfer for length %d", n)
		}
		clear(v.owned.head[0][:])
		clear(v.data[0][:])
	}
	for i, p := range held {
		if p.err != nil || p.addr != s.remote || !bytes.Equal(p.data, bytes.Repeat([]byte{byte(i + 1)}, sizes[i])) {
			t.Fatalf("packet %d changed after slot reuse", i)
		}
		if sizes[i] > datagramSize && sizes[i] <= largeDatagramSize {
			if cap(p.data) != largeDatagramSize || !bytes.Equal(p.data[sizes[i]:largeDatagramSize], make([]byte, largeDatagramSize-sizes[i])) {
				t.Fatalf("shared large block %d contains stale bytes", i)
			}
		}
		ReleaseDatagram(p.data)
	}
}

// Linux reports a 32-bit mmsghdr length, Darwin uses size_t.
func setVectorLength[T uint32 | uint64](dst *T, n int) { *dst = T(n) }

func TestConnectedHandoffClearsUnusedTail(t *testing.T) {
	v := connectedVector()
	defer releaseVector(v)
	if v.owned == nil {
		t.Fatal("missing receive heads")
	}
	s := &Socket{remote: &net.UDPAddr{}}
	h := &v.headers[0]
	h.Flags = 0
	h.SetControllen(0)
	for _, n := range []int{shortDatagramSize + 1, 1200, 1472, pathDatagramSize} {
		head := v.owned.head[0]
		for i := range head {
			head[i] = 0xab
		}
		setVectorLength(&h.dataLen, n)
		packet := s.appendVectorPacket(nil, v, 0)[0].data
		if !bytes.Equal(packet, bytes.Repeat([]byte{0xab}, n)) || !bytes.Equal(packet[n:cap(packet)], make([]byte, cap(packet)-n)) {
			t.Fatalf("unexpected data for %d", n)
		}
		ReleaseDatagram(packet)
	}
}

// The socket starts conservatively when GRO is enabled. A short read
// or single-slot fallback must not enlarge a live vector under pressure.
func TestVectorBudgetFollowsDetachedPackets(t *testing.T) {
	r := receiver{batch: new(receiveVector)}
	batch := func(count, packets, want int) {
		t.Helper()
		r.count = count
		r.ready = make([]receivedPacket, packets)
		r.observeBatch()
		if int(r.groSlots) != want {
			t.Fatalf("%d messages/%d packets: got %d slots, want %d", count, packets, r.groSlots, want)
		}
	}
	batch(readBatch, readBatch, 0)
	r.groSlots = readBatch
	batch(readBatch, readBatch*2, readBatch/2)
	batch(1, 1, readBatch/2)
	batch(8, 100, baseGROSlots)
	batch(1, 64, baseGROSlots)
	batch(2, 4, baseGROSlots)
	for n := baseGROSlots; n < readBatch/2; n++ {
		batch(n, 2*n, n+1)
	}
	batch(readBatch/2, readBatch, readBatch/2)
	batch(maxGROSlots, maxGROSlots, maxGROSlots)

	// The same fan-out at two MTUs should spend different byte budgets.
	for i := range maxGROSlots {
		setVectorLength(&r.batch.headers[i].dataLen, 12*1400)
	}
	batch(maxGROSlots, maxGROSlots*12, baseGROSlots)
	for i := range maxGROSlots {
		setVectorLength(&r.batch.headers[i].dataLen, 12*4096)
	}
	batch(baseGROSlots, baseGROSlots*12, 2)
	batch(1, 1, 2)
	for n := 2; n < maxGROSlots; n++ {
		batch(n, n, n+1)
	}
	batch(maxGROSlots, maxGROSlots, maxGROSlots)
}

// Exercise the reduced width on both supported platforms. The packet
// count is bounded, but each received message still has maxUDP capacity.
func TestVectorBudgetPreservesDatagrams(t *testing.T) {
	addr := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}
	server, err := net.ListenUDP("udp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	peer, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	rx := New(server)
	if rx.rx.raw == nil {
		t.Skip("no vector receiver")
	}
	rx.rx.groSlots = baseGROSlots
	if err := server.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	for i := range readBatch {
		if _, err := peer.Write(bytes.Repeat([]byte{byte(i)}, 5000+i)); err != nil {
			t.Fatal(err)
		}
	}
	for i := range readBatch {
		b, _, _, err := rx.ReadDatagram()
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && rx.rx.count > baseGROSlots {
			t.Fatal("first vector exceeded budget", rx.rx.count)
		}
		if !bytes.Equal(b, bytes.Repeat([]byte{byte(i)}, 5000+i)) {
			t.Fatalf("packet %d corrupted or misordered, length %d", i, len(b))
		}
		ReleaseDatagram(b)
	}
}

// A quiet GRO socket can abruptly receive eight full-size aggregates.
// Assert the physical bound independently of the feedback after that read.
func TestVectorBurstBound(t *testing.T) {
	for _, tc := range []struct{ gro, available, want int }{
		{0, readBatch, readBatch}, {0, 1, 1}, {readBatch, readBatch, maxGROSlots},
		{2, readBatch, 2}, {maxGROSlots, 1, 1},
	} {
		r := receiver{groSlots: uint8(tc.gro)}
		if got := r.vectorWidth(tc.available); got != tc.want {
			t.Fatalf("%+v: got %d", tc, got)
		}
	}
	if maxGROSlots*maxUDP > 512<<10 {
		t.Fatal("first GRO burst exceeds half a MiB")
	}
}

func TestMixedGROPressure(t *testing.T) {
	// A single large aggregate and seven small ACKs fit the projected mean
	// budget. Treat that as a burst warning before detaching more packets.
	r := receiver{batch: new(receiveVector), groSlots: maxGROSlots, count: maxGROSlots}
	setVectorLength(&r.batch.headers[0].dataLen, 15*4096)
	for i := 1; i < r.count; i++ {
		setVectorLength(&r.batch.headers[i].dataLen, 40)
	}
	r.ready = make([]receivedPacket, 15+r.count-1)
	r.observeBatch()
	if got := r.vectorWidth(readBatch); got != 2 {
		t.Fatalf("mixed width = %d", got)
	}
	if got := r.vectorWidth(1); got != 1 {
		t.Fatal("contended fallback grew")
	}
	r.count = 2
	r.ready = r.ready[:2]
	for i := range r.count {
		setVectorLength(&r.batch.headers[i].dataLen, 40)
	}
	for seen := 0; seen < groRecoveryMessages; seen += 2 {
		if got := r.vectorWidth(readBatch); got != 2 {
			t.Fatalf("at %d ordinary packets width=%d", seen, got)
		}
		r.observeBatch()
	}
	if r.vectorWidth(readBatch) <= 2 {
		t.Fatal("ordinary traffic did not recover")
	}
	for r.vectorWidth(readBatch) < maxGROSlots {
		r.count = r.vectorWidth(readBatch)
		r.ready = r.ready[:r.count]
		old := r.count
		r.observeBatch()
		if r.vectorWidth(readBatch) <= old {
			t.Fatal("growth stalled")
		}
	}
}

func TestGROBudgetAfterSocketDrain(t *testing.T) {
	r := receiver{batch: new(receiveVector), groSlots: maxGROSlots, count: 1}
	const threshold = groByteBudget / maxGROSlots
	r.ready = make([]receivedPacket, 4)
	setVectorLength(&r.batch.headers[0].dataLen, threshold-1)
	r.observeBatch()
	if r.groHold != 0 {
		t.Fatal("small aggregate armed hold")
	}
	setVectorLength(&r.batch.headers[0].dataLen, threshold)
	r.observeBatch()
	if r.groHold != groRecoveryMessages || r.vectorWidth(readBatch) != 2 {
		t.Fatal("full slot did not limit burst")
	}
	r.drained = true
	if r.vectorWidth(readBatch) != 1 || r.vectorWidth(1) != 1 || r.vectorWidth(0) != 0 {
		t.Fatal("poll wake should only touch the first available slot")
	}
	r.ready = r.ready[:1]
	setVectorLength(&r.batch.headers[0].dataLen, 64)
	r.observeBatch()
	if r.drained || r.vectorWidth(readBatch) != 2 || r.groHold != groRecoveryMessages-1 {
		t.Fatal("does not recover for a queued second read")
	}
	r.drained = true
	r.groHold = 0
	if r.vectorWidth(readBatch) < 2 {
		t.Fatal("ordinary traffic narrowed without recent aggregation")
	}
	r.groSlots = 0
	if r.vectorWidth(readBatch) != readBatch {
		t.Fatal("changed plain UDP")
	}
}
