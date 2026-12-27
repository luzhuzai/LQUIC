package qpack

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

func vector(s string) []byte {
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		panic(err)
	}
	return b
}

func feedEncoder(t *testing.T, d *Decoder, data []byte) {
	t.Helper()
	if err := d.ConsumeEncoder(iotest.OneByteReader(bytes.NewReader(data))); err != io.EOF {
		t.Fatal(err)
	}
}
func feedDecoder(t *testing.T, e *Encoder, data []byte) {
	t.Helper()
	if err := e.ConsumeDecoder(iotest.OneByteReader(bytes.NewReader(data))); err != io.EOF {
		t.Fatal(err)
	}
}

func TestRFC9204AppendixB(t *testing.T) {
	var reply bytes.Buffer
	d := NewDecoder(220, 2, &reply)
	decode := func(id uint64, s string, want ...HeaderField) {
		t.Helper()
		got, err := d.Decode(id, vector(s), nil)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatalf("section %s: %+v, %v, want %+v", s, got, err, want)
		}
	}
	decode(0, "0000 510b 2f69 6e64 6578 2e68 746d 6c", HeaderField{Name: ":path", Value: "/index.html"})
	feedEncoder(t, d, vector("3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468"))
	auth := HeaderField{Name: ":authority", Value: "www.example.com"}
	decode(4, "0381 10 11", auth, HeaderField{Name: ":path", Value: "/sample/path"})
	feedEncoder(t, d, vector("4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565"))
	if err := d.Cancel(8); err != nil {
		t.Fatal(err)
	}
	feedEncoder(t, d, vector("02"))
	decode(12, "0500 80 c1 81", auth, HeaderField{Name: ":path", Value: "/"}, HeaderField{Name: "custom-key", Value: "custom-value"})
	feedEncoder(t, d, vector("810d 6375 7374 6f6d 2d76 616c 7565 32"))
	if d.table.size != 215 || d.table.oldest() != 1 || d.table.inserted != 5 {
		t.Fatalf("table=%+v", d.table)
	}
	if got, want := reply.Bytes(), vector("01 01 84 01 48 01 8c 01"); !bytes.Equal(got, want) {
		t.Fatalf("decoder stream %x, want %x", got, want)
	}
	decode(16, "0600 40 01 61", HeaderField{Name: "custom-key", Value: "a"})
	decode(20, "0680 08 01 61", HeaderField{Name: "custom-key", Value: "a", NeverIndex: true})
	feedEncoder(t, d, vector("20"))
	if d.table.size != 0 || d.table.inserted != 5 {
		t.Fatal("capacity=0 reset absolute indexes")
	}
}

func TestBlockedSectionAndCancel(t *testing.T) {
	for _, cancel := range []bool{true, false} {
		var reply bytes.Buffer
		d := NewDecoder(128, 1, &reply)
		abort := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			fields, err := d.Decode(4, vector("0280 10"), abort)
			if err == nil && (len(fields) != 1 || fields[0].Name != "x" || fields[0].Value != "y") {
				err = fmt.Errorf("fields=%v", fields)
			}
			result <- err
		}()
		deadline := time.Now().Add(time.Second)
		for {
			d.mu.Lock()
			waiting := d.blocked[4]
			d.mu.Unlock()
			if waiting == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("section did not block")
			}
			time.Sleep(time.Millisecond)
		}
		if _, err := d.Decode(8, vector("0280 10"), nil); err == nil {
			t.Fatal("blocked stream limit not enforced")
		}
		if cancel {
			close(abort)
		} else {
			feedEncoder(t, d, vector("3f61 41 78 01 79"))
		}
		select {
		case err := <-result:
			if cancel && !errors.Is(err, ErrCanceled) || !cancel && err != nil {
				t.Fatalf("cancel=%t: %v", cancel, err)
			}
		case <-time.After(time.Second):
			t.Fatal("blocked section did not wake")
		}
		if len(d.blocked) != 0 {
			t.Fatal("blocked stream leaked")
		}
	}
}

func TestEncoderAcknowledgmentsAndEviction(t *testing.T) {
	var changes, feedback bytes.Buffer
	e := NewEncoder(&changes)
	if err := e.Configure(64, 1); err != nil {
		t.Fatal(err)
	}
	d := NewDecoder(64, 1, &feedback)
	encode := func(id uint64, value string, dynamic bool) {
		t.Helper()
		f := []HeaderField{{Name: "x", Value: value}}
		block, err := e.Encode(id, f, MaxFieldSectionSize)
		if err != nil || (block[0] != 0) != dynamic {
			t.Fatalf("section %d=%x, dynamic=%t, err=%v", id, block, dynamic, err)
		}
		feedEncoder(t, d, changes.Bytes())
		changes.Reset()
		decoded, err := d.Decode(id, block, nil)
		if err != nil || !reflect.DeepEqual(decoded, f) {
			t.Fatalf("decode %d: %v, %v", id, decoded, err)
		}
	}
	encode(0, "first", true)
	encode(4, "first", false)           // at blocked stream limit
	feedDecoder(t, e, feedback.Next(1)) // insertion confirmed, reference outstanding
	encode(8, "another", false)
	encode(12, "first", true)
	feedDecoder(t, e, feedback.Bytes())
	feedback.Reset()
	for i := 0; i < 16; i++ {
		encode(uint64(16+4*i), fmt.Sprint(i), true)
		feedDecoder(t, e, feedback.Bytes())
		feedback.Reset()
	}
	if e.known != 17 || e.sections != 0 {
		t.Fatalf("known=%d, outstanding sections=%d", e.known, e.sections)
	}
}

func TestNeverIndexedAndStaticFallback(t *testing.T) {
	for _, capacity := range []uint64{0, 128, 4096, 1 << 40} {
		var updates, reply bytes.Buffer
		e := NewEncoder(&updates)
		if err := e.Configure(capacity, 0); err != nil {
			t.Fatal(err)
		}
		d := NewDecoder(capacity, 0, &reply)
		fields := []HeaderField{{Name: ":method", Value: "GET"}, {Name: "cookie", Value: "sid=123"}, {Name: "authorization", Value: ""}, {Name: "private", Value: "abc", NeverIndex: true}, {Name: "user-agent", Value: "LQUIC/1.0"}}
		block, err := e.Encode(0, fields, MaxFieldSectionSize)
		if err != nil {
			t.Fatal(err)
		}
		if block[0] != 0 {
			t.Fatalf("blocked on first insert with no blocked streams allowed: %x", block)
		}
		if capacity == 0 && updates.Len() != 0 {
			t.Fatal("encoder instruction at zero capacity")
		}
		feedEncoder(t, d, updates.Bytes())
		got, err := d.Decode(0, block, nil)
		fields[1].NeverIndex = true
		fields[2].NeverIndex = true
		if err != nil || !reflect.DeepEqual(got, fields) {
			t.Fatalf("decode=%+v want %+v, err=%v", got, fields, err)
		}
		for _, f := range d.table.entries {
			if f.Name != "user-agent" {
				t.Fatalf("sensitive field inserted: %+v", f)
			}
		}
	}
}

func TestInvalidRepresentationsAndFeedback(t *testing.T) {
	for _, s := range []string{"", "00", "0080", "0000 ff24", "0000 80", "0000 10", "0000 21 78 81 ff", "0000 27 80", "0000 20 7f ffffffffffffffffff7f", "0100", "0a00", "0200 c0", "0200 10", "0200 81", "0200 0f"} {
		d := NewDecoder(128, 0, io.Discard)
		feedEncoder(t, d, vector("3f61 41 78 01 79"))
		if _, err := d.Decode(0, vector(s), nil); err == nil {
			t.Errorf("invalid block %q accepted", s)
		}
	}
	for _, s := range []string{"3f62", "00", "41 78 01 79", "3f61 ff24 00", "3f61 80 00", "3f61 61ff 00", "3f61 41 78 7f 8108"} {
		d := NewDecoder(128, 0, io.Discard)
		if err := d.ConsumeEncoder(bytes.NewReader(vector(s))); err == nil || err == io.EOF {
			t.Errorf("invalid encoder instruction %q accepted", s)
		}
	}
	for _, s := range []string{"00", "01", "80", "ff ffffffffffffffffff7f"} {
		e := NewEncoder(io.Discard)
		if err := e.ConsumeDecoder(bytes.NewReader(vector(s))); err == nil || err == io.EOF {
			t.Errorf("invalid decoder instruction %q accepted", s)
		}
	}
}

func TestConcurrentSections(t *testing.T) {
	in, updates := io.Pipe()
	acks, feedback := io.Pipe()
	e := NewEncoder(updates)
	d := NewDecoder(4096, 16, feedback)
	done := make(chan error, 2)
	go func() { done <- d.ConsumeEncoder(in) }()
	go func() { done <- e.ConsumeDecoder(acks) }()
	if err := e.Configure(4096, 16); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := range 100 {
		group.Add(1)
		go func() {
			defer group.Done()
			id := uint64(i) * 4
			want := []HeaderField{{Name: "x-stream", Value: fmt.Sprint(i)}, {Name: "user-agent", Value: "LQUIC"}}
			block, err := e.Encode(id, want, MaxFieldSectionSize)
			if err != nil {
				t.Error(err)
				return
			}
			got, err := d.Decode(id, block, nil)
			if err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("stream %d: fields=%v, err=%v", id, got, err)
			}
		}()
	}
	group.Wait()
	updates.Close()
	if err := <-done; err != io.EOF {
		t.Fatal(err)
	}
	feedback.Close()
	if err := <-done; err != io.EOF {
		t.Fatal(err)
	}
	if e.sections != 0 || e.known != d.table.inserted {
		t.Fatalf("outstanding=%d, known=%d, inserted=%d", e.sections, e.known, d.table.inserted)
	}
}

func TestIntegerRange(t *testing.T) {
	for bits := uint(3); bits <= 8; bits++ {
		for _, n := range []uint64{0, 1, 31, 62, 63, 64, 127, 128, 254, 255, 256, 16384, 1 << 35, maxInt} {
			buf := appendInt(nil, 0, bits, n)
			if result, err := readInt(bytes.NewReader(buf[1:]), buf[0], bits); err != nil || result != n {
				t.Fatalf("n=%d prefix=%d returned %d, %v", n, bits, result, err)
			}
		}
	}
}

func TestDecodeIntoStorage(t *testing.T) {
	d := NewDecoder(0, 0, io.Discard)
	var scratch [8]HeaderField
	for _, n := range []int{1, len(scratch), len(scratch) + 1, 2} {
		block := append([]byte{0, 0}, bytes.Repeat([]byte{0xc1}, n)...)
		reader := bytes.NewReader(append(block, 0xff))
		fields, err := d.DecodeInto(scratch[:], 0, reader, uint64(len(block)), nil)
		if err != nil || len(fields) != n || reader.Len() != 1 {
			t.Fatalf("n=%d len=%d remaining=%d err=%v", n, len(fields), reader.Len(), err)
		}
		if n <= len(scratch) && &fields[0] != &scratch[0] {
			t.Fatal("did not use caller storage")
		}
		for _, field := range fields {
			if field.Name != ":path" || field.Value != "/" {
				t.Fatalf("bad field: %+v", field)
			}
		}
	}
}

func TestOutstandingSectionOrderAndCancellation(t *testing.T) {
	e := NewEncoder(io.Discard)
	if err := e.Configure(4096, 1); err != nil {
		t.Fatal(err)
	}
	send := func(id uint64, value string, dynamic bool) {
		t.Helper()
		block, err := e.Encode(id, []HeaderField{{Name: "x-tag", Value: value}}, MaxFieldSectionSize)
		if err != nil || (block[0] != 0) != dynamic {
			t.Fatalf("stream %d, block %x, dynamic %t, err %v", id, block, dynamic, err)
		}
	}
	ack := func(id uint64, known uint64, pending int) {
		t.Helper()
		if err := e.feedback(0x80, id); err != nil || e.known != known || e.sections != pending {
			t.Fatalf("ACK %d, known %d, pending %d, err %v", id, e.known, e.sections, err)
		}
	}
	send(4, "first", true)
	if err := e.feedback(0, 1); err != nil {
		t.Fatal(err)
	}
	send(4, "second", true)
	send(4, "first", true)
	// The unconfirmed second section occupies the only blocked-stream
	// slot even though the oldest and newest sections are confirmed.
	if _, ok := e.referenceLimits(8); ok {
		t.Fatal("lost blocked section behind the queue head")
	}
	ack(4, 1, 2)
	if before, _ := e.referenceLimits(8); before != 0 {
		t.Fatal("last reference stopped protecting the oldest entry")
	}
	ack(4, 2, 1)
	if before, ok := e.referenceLimits(8); before != 0 || !ok {
		t.Fatal("blocked-stream credit or eviction limit lost")
	}
	send(4, "second", true)
	send(8, "second", true)
	ack(4, 2, 2)
	ack(4, 2, 1)
	if err := e.feedback(0x80, 4); err == nil {
		t.Fatal("accepted duplicate acknowledgment")
	}
	for range 255 {
		send(12, "first", true)
	}
	send(16, "first", false)
	for range 2 {
		if err := e.feedback(0x40, 12); err != nil || e.sections != 1 {
			t.Fatalf("cancel left %d pending sections, err %v", e.sections, err)
		}
	}
	send(20, "first", true)
	ack(8, 2, 1)
	ack(20, 2, 0)
	if len(e.pending) != 0 {
		t.Fatal("retained acknowledged sections")
	}
}
