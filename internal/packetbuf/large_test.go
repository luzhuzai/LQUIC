package packetbuf_test

import (
	"bytes"
	"runtime"
	"sync"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/packetbuf"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/internal/udpio"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestConcurrentLargeBlockOwnership(t *testing.T) {
	testBlockOwnership(t, packetbuf.Size, func() []byte { return packetbuf.Get()[:] })
}

func TestConcurrentPathBlockOwnership(t *testing.T) {
	testBlockOwnership(t, packetbuf.PathSize, func() []byte { return packetbuf.GetPath()[:] })
}

func testBlockOwnership(t *testing.T, size int, acquire func() []byte) {
	t.Helper()
	zero := make([]byte, size)
	var wg sync.WaitGroup
	for id := range 12 {
		wg.Go(func() {
			src := bytes.Repeat([]byte{byte(id + 1)}, size)
			conn := new(transport.Connection)
			for i := range 128 {
				n := size - i%128
				var f wire.StreamFrame
				f.OwnData(src[:n])
				packet := acquire()
				if !bytes.Equal(packet, zero) {
					t.Error("stale contents in packet")
					return
				}
				copy(packet, src)
				packet[0] ^= 0xff
				datagram := udpio.CopyDatagram(src[:n-1])
				runtime.Gosched()
				if cap(datagram) != size || cap(f.Data) != size || !bytes.Equal(datagram, src[:n-1]) || !bytes.Equal(f.Data, src[:n]) || packet[0] != ^src[0] {
					t.Error("shared live block or wrong payload length")
					return
				}
				for _, b := range [][]byte{datagram, f.Data} {
					if !bytes.Equal(b[len(b):cap(b)], zero[:cap(b)-len(b)]) {
						t.Error("stale bytes in spare capacity")
						return
					}
				}
				transport.ReleaseBatch(conn, []transport.OutboundDatagram{{Data: packet[:size-8]}})
				udpio.ReleaseDatagram(datagram)
				if !bytes.Equal(f.Data, src[:n]) {
					t.Error("outstanding STREAM changed")
					return
				}
				f.Data = f.Data[:10]
				f.ReleaseData()
			}
		})
	}
	wg.Wait()
}

func TestCopyPartsOwnsBothFragmentsAndClearsTail(t *testing.T) {
	for _, n := range []int{2049, 3600, packetbuf.Size, 3000} {
		src := make([]byte, n)
		for i := range src {
			src[i] = byte(i % 251)
		}
		want := bytes.Clone(src)
		b := packetbuf.CopyParts(src[:1536], src[1536:])
		clear(src)
		if cap(b) != packetbuf.Size || !bytes.Equal(b, want) || !bytes.Equal(b[n:cap(b)], make([]byte, packetbuf.Size-n)) {
			t.Fatal("invalid joined packet", n)
		}
		packetbuf.Put((*[packetbuf.Size]byte)(b[:cap(b)]))
	}
}
