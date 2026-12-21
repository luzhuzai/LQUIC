package udpio

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestVectorGROSegmentsAndECN(t *testing.T) {
	if unsafe.Sizeof(messageHeader{}) != unix.SizeofMmsghdr {
		t.Fatal("unexpected recvmmsg ABI")
	}
	s := new(Socket)
	v := newReceiveVector(2)
	for i, data := range []string{"abcdefghij", "klmno"} {
		v.addr[i].Family = unix.AF_INET
		v.addr[i].Addr[3] = byte(i + 1)
		v.headers[i].Namelen = unix.SizeofSockaddrInet4
		v.headers[i].dataLen = uint32(copy(v.data[i][:], data))
		b := appendControl(v.control[i][:0], unix.IPPROTO_IP, unix.IP_TOS, []byte{byte(i + 1)})
		b = appendControl(b, unix.SOL_UDP, unix.UDP_GRO, binary.NativeEndian.AppendUint32(nil, 4))
		v.headers[i].SetControllen(len(b))
		s.rx.ready = s.appendVectorPacket(s.rx.ready, v, i)
		clear(v.data[i][:])
	}
	want := []string{"abcd", "efgh", "ij", "klmn", "o"}
	if len(s.rx.ready) != len(want) {
		t.Fatal(len(s.rx.ready))
	}
	for i, p := range s.rx.ready {
		mark := byte(1 + i/3)
		if p.err != nil || string(p.data) != want[i] || p.mark != mark || p.addr.IP.To4()[3] != mark {
			t.Fatalf("segment %d: %+v", i, p)
		}
		ReleaseDatagram(p.data)
	}
}

func TestConnectedVectorGROAndTruncation(t *testing.T) {
	v := connectedVector()
	defer releaseVector(v)
	s := &Socket{remote: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 4433}}
	i := readBatch - 1
	h := &v.headers[i]
	head := v.owned.head[i]
	for _, flags := range []int32{unix.MSG_CTRUNC, unix.MSG_TRUNC} {
		h.Flags = flags
		h.dataLen = 1200
		got := s.appendVectorPacket(nil, v, i)
		if len(got) != 1 || got[0].err != io.ErrShortBuffer || got[0].data != nil || v.owned.head[i] != head {
			t.Fatal("returned an incomplete datagram or relinquished the slot")
		}
	}
	h.Flags = 0
	for _, tc := range [][2]int{{1200, 120}, {1200, 600}, {1536, 512}, {1537, 1400}, {3072, 1536}, {4096, 2048}, {4096, 1250}, {maxUDP, 1250}} {
		size, seg := tc[0], tc[1]
		head = v.owned.head[i]
		payload := make([]byte, size)
		for j := range payload {
			payload[j] = byte(j % 251)
		}
		n := copy(head[:], payload)
		copy(v.data[i][pathDatagramSize:], payload[n:])
		h.dataLen = uint32(size)
		control := appendControl(v.control[i][:0], unix.IPPROTO_IP, unix.IP_TOS, []byte{2})
		control = appendControl(control, unix.SOL_UDP, unix.UDP_GRO, binary.NativeEndian.AppendUint32(nil, uint32(seg)))
		h.SetControllen(len(control))
		got := s.appendVectorPacket(nil, v, i)
		clear(v.data[i][:])
		clear(v.owned.head[i][:])
		direct := seg > shortDatagramSize && seg <= pathDatagramSize
		if len(got) != (size+seg-1)/seg || (v.owned.head[i] != head) != direct {
			t.Fatal("wrong segment count or head ownership", size)
		}
		if direct && (&got[0].data[0] != &head[0] || !bytes.Equal(head[seg:], make([]byte, pathDatagramSize-seg))) {
			t.Fatal("GRO head transfer exposed the adjacent datagram", size)
		}
		for j, p := range got {
			if p.err != nil || p.addr != s.remote || p.mark != 2 || !bytes.Equal(p.data, payload[j*seg:min(size, (j+1)*seg)]) {
				t.Fatalf("GRO segment %d corrupted at total size %d", j, size)
			}
			ReleaseDatagram(p.data)
		}
	}
}

func TestConnectedIPv4ReceiveVector(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	conn, err := net.DialUDP("udp4", nil, listener.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	tx, rx := New(listener), New(conn)
	if !rx.rx.connected || tx.rx.connected {
		t.Fatal("connected mode selection")
	}
	if err := rx.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	sizes := []int{0, 256, 257, 1200, 1452, pathDatagramSize, pathDatagramSize + 1, 4096, 8192}
	var saved [][]byte
	for i, n := range sizes {
		if sent, e := tx.WriteToUDP(bytes.Repeat([]byte{byte(i)}, n), conn.LocalAddr().(*net.UDPAddr), 2); e != nil || sent != n {
			t.Fatal(sent, e)
		}
		b, a, mark, e := rx.ReadDatagram()
		if e != nil || len(b) != n || a.String() != listener.LocalAddr().String() {
			t.Fatal(n, len(b), a, e)
		}
		if n > 0 && rx.CanECN() && tx.CanECN() && mark != 2 {
			t.Fatal("lost ECN", n, mark)
		}
		saved = append(saved, b)
	}
	for i, b := range saved {
		if !bytes.Equal(b, bytes.Repeat([]byte{byte(i)}, sizes[i])) {
			t.Fatal("read changed earlier bytes", i)
		}
		ReleaseDatagram(b)
	}
}
