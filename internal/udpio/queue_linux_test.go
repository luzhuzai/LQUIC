package udpio

import (
	"net"
	"testing"
)

func TestLinuxReceiveBudget(t *testing.T) {
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	// The same checks apply on unprivileged runners and hosts with a
	// larger per-socket allowance. Never require a privileged syscall.
	original := open()
	if err := original.SetReadBuffer(32768); err != nil {
		t.Fatal(err)
	}
	before, _, err := (&Socket{UDPConn: original}).bufferSizes()
	if err != nil {
		t.Fatal(err)
	}
	preserved := NewWithBuffers(original, -1, -1)
	if b := preserved.Buffers; b.ReadActual != before || b.ReadRequested != 0 {
		t.Fatal(b)
	}

	const target = 4 << 20
	manual := NewWithBuffers(open(), target, -1)
	automatic := New(open())
	if b := automatic.Buffers; b.QueryError != "" || b.ReadError != "" ||
		b.ReadRequested == target && b.ReadActual < manual.Buffers.ReadActual ||
		b.ReadRequested == 0 && b.ReadActual < target {
		t.Fatalf("automatic=%+v manual=%+v", b, manual.Buffers)
	}
	if got, _, err := preserved.bufferSizes(); err != nil || got != before {
		t.Fatal(got, err)
	}
	if (&Socket{}).expandReceiveQueue(target) {
		t.Fatal("expanded missing socket")
	}
}
