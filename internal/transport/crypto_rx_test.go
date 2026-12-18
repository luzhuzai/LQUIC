package transport

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/internal/packetprotection"
	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestCryptoReassemblySparseOffsets(t *testing.T) {
	var r cryptoRx
	if _, err := r.receive(maxCryptoEnd, nil); err != nil || r.pages != nil {
		t.Fatalf("empty frame allocated memory: %v", err)
	}
	if _, err := r.receive(wire.MaxVarInt, []byte{1}); !errors.Is(err, wire.ErrValueRange) || errorCode(err) != 0x07 {
		t.Fatalf("offset overflow: %v", err)
	}
	for _, off := range []uint64{maxCryptoEnd, wire.MaxVarInt - 1} {
		if _, err := r.receive(off, []byte{1}); !errors.Is(err, errCryptoBuffer) || errorCode(err) != 0x0d {
			t.Fatalf("CRYPTO_BUFFER_EXCEEDED: %v", err)
		}
	}
	if r.pages != nil {
		t.Fatal("out of range input allocated memory")
	}
	for range 10 {
		if out, err := r.receive(maxCryptoEnd-1, []byte{0}); err != nil || len(out) > 0 {
			t.Fatalf("sparse high offset: %x %v", out, err)
		}
	}
	pages, blocks := 0, 0
	for _, p := range r.pages {
		if p != nil {
			pages++
			for _, b := range p {
				if b != nil {
					blocks++
				}
			}
		}
	}
	if pages != 1 || blocks != 1 || r.next != 0 {
		t.Fatalf("sparse layout pages=%d blocks=%d next=%d", pages, blocks, r.next)
	}
	if allocs := testing.AllocsPerRun(100, func() { _, _ = r.receive(maxCryptoEnd-1, []byte{0}) }); allocs != 0 {
		t.Fatalf("duplicate allocated %v times", allocs)
	}
}

func TestCryptoOverlapIsAtomic(t *testing.T) {
	var r cryptoRx
	first := bytes.Repeat([]byte("x"), cryptoBlockSize-1)
	if data, err := r.receive(0, first); err != nil || !bytes.Equal(data, first) {
		t.Fatalf("first range: %v", err)
	}
	first[0] = 'o'
	if _, err := r.receive(0, first); !errors.Is(err, errCryptoConflict) {
		t.Fatal("delivered conflict accepted")
	}
	if out, err := r.receive(cryptoBlockSize, []byte("abc")); err != nil || out != nil {
		t.Fatalf("out of order %x %v", out, err)
	}
	// This overlaps the delivered range, includes one new byte and then
	// conflicts with a buffered byte in a different block.
	if _, err := r.receive(cryptoBlockSize-2, []byte("x!abD")); !errors.Is(err, errCryptoConflict) {
		t.Fatal("buffered conflict accepted")
	}
	out, err := r.receive(cryptoBlockSize-2, []byte("x?ab"))
	if err != nil || string(out) != "?abc" {
		t.Fatalf("failed insertion leaked into stream: %q %v", out, err)
	}
	out, err = r.receive(cryptoBlockSize-2, []byte("x?abcde"))
	if err != nil || string(out) != "de" {
		t.Fatalf("partial duplicate: %q %v", out, err)
	}
}

func TestCryptoReassemblyRandomOrdering(t *testing.T) {
	const size = cryptoPageSize*2 + 323
	data := make([]byte, size)
	rng := rand.New(rand.NewPCG(820, 91))
	for i := range data {
		data[i] = byte(rng.Uint32())
	}
	var c Connection
	var got []byte
	present := make([]bool, size)
	next := 0
	feed := func(off, end int) {
		t.Helper()
		out, err := c.reassembleCrypto(tlsquic.LevelHandshake, uint64(off), data[off:end])
		if err != nil {
			t.Fatal(err)
		}
		for i := off; i < end; i++ {
			present[i] = true
		}
		for next < size && present[next] {
			next++
		}
		if !bytes.Equal(out, data[len(got):next]) {
			t.Fatalf("received [%d,%d) yielded %d bytes, wanted [%d,%d)", off, end, len(out), len(got), next)
		}
		got = append(got, out...)
	}
	// Exercise partially populated words and crossed block/page boundaries.
	for range 500 {
		pos := rng.IntN(size)
		feed(pos, min(size, pos+rng.IntN(1280)))
	}
	for _, i := range rng.Perm((size + 510) / 511) {
		feed(i*511, min(size, (i+1)*511))
	}
	if !bytes.Equal(got, data) {
		t.Fatalf("delivered %d/%d bytes", len(got), len(data))
	}
	feed(0, len(data))
}

func TestCryptoReassemblyLevelDiscard(t *testing.T) {
	c := &Connection{recovery: recovery.New(1200, 25*time.Millisecond)}
	for _, level := range []tlsquic.EncryptionLevel{tlsquic.LevelInitial, tlsquic.LevelHandshake, tlsquic.LevelApplication} {
		c.keysRead[level] = new(packetprotection.Keys)
		if _, err := c.reassembleCrypto(level, 0, []byte{byte(level)}); err != nil {
			t.Fatal(err)
		}
		if _, err := c.reassembleCrypto(level, 5000, []byte("delayed")); err != nil {
			t.Fatal(err)
		}
	}
	for _, level := range []tlsquic.EncryptionLevel{tlsquic.LevelInitial, tlsquic.LevelHandshake} {
		c.discardLevelLocked(level)
		if c.crypto[level] != (cryptoRx{}) {
			t.Errorf("reassembly state retained after discarding %v", level)
		}
	}
	r := &c.crypto[tlsquic.LevelApplication]
	if r.pages == nil || r.next != 1 || r.highest != 5007 {
		t.Fatalf("application key space lost: %+v", r)
	}
	if err := c.handleFrameLocked(tlsquic.LevelEarly, 2, wire.CryptoFrame{Data: []byte{0}}); err == nil || c.crypto[tlsquic.LevelEarly].pages != nil {
		t.Fatal("accepted CRYPTO data in 0-RTT")
	}
}

func TestLongHeaderScratchLifetime(t *testing.T) {
	for _, order := range [][]tlsquic.EncryptionLevel{
		{tlsquic.LevelInitial, tlsquic.LevelHandshake},
		{tlsquic.LevelInitial, tlsquic.LevelHandshake, tlsquic.LevelEarly},
		{tlsquic.LevelInitial, tlsquic.LevelEarly, tlsquic.LevelHandshake},
	} {
		c := resetConnection()
		c.rxPacket = make([]byte, 1200)
		c.keysRead[tlsquic.LevelApplication] = new(packetprotection.Keys)
		for _, level := range order {
			c.keysRead[level] = new(packetprotection.Keys)
		}
		for i, level := range order {
			c.discardLevelLocked(level)
			if (c.rxPacket == nil) != (i == len(order)-1) {
				t.Fatalf("discard order %v after %v: retained %d bytes", order, level, cap(c.rxPacket))
			}
		}
	}
}

func BenchmarkCryptoReassembly(b *testing.B) {
	payload := bytes.Repeat([]byte{0xac}, 64<<10)
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	for b.Loop() {
		var r cryptoRx
		for pos := len(payload); pos > 0; {
			start := max(0, pos-1152)
			if _, err := r.receive(uint64(start), payload[start:pos]); err != nil {
				b.Fatal(err)
			}
			pos = start
		}
	}
}
