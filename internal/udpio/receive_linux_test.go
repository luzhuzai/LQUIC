package udpio

import (
	"encoding/binary"
	"testing"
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
