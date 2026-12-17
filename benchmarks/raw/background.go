package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"sync/atomic"
	"time"

	"lquic-compare/internal/peers"
)

// A separate, paced stream on the RPC connection. The marker makes it
// visible to the server even when all payload flows towards the client.
type background struct {
	delivered atomic.Uint64
	stop      chan struct{}
	done      chan struct{}
	sent      chan struct{}
}

func startBackground(ctx context.Context, send, accept peers.Open, mbps int, down bool) *background {
	if mbps < 1 || mbps > 100000 {
		panic("invalid background bandwidth")
	}
	var a, b io.ReadWriteCloser
	var err error
	if send != nil {
		a, err = send(ctx)
		check(err)
		if n, err := a.Write([]byte{42}); err != nil || n != 1 {
			panic("background marker")
		}
	}
	if accept != nil {
		b, err = accept(ctx)
		check(err)
		var marker [1]byte
		_, err = io.ReadFull(b, marker[:])
		check(err)
		if marker[0] != 42 {
			panic("bad stream marker")
		}
	}
	if down {
		a, b = b, a
	}
	const size = 32 << 10
	chunk := func() []byte {
		p := make([]byte, size)
		for i := 0; i < size; i += 8 {
			binary.BigEndian.PutUint64(p[i:], uint64(i))
		}
		return p
	}
	bg := &background{sent: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{})}
	ready := make(chan struct{})
	if b != nil {
		check(b.Close())
		go func() {
			defer close(bg.done)
			want := chunk()
			buf := make([]byte, size)
			for i := uint64(0); ; i++ {
				n, err := io.ReadFull(b, buf)
				if err == io.EOF && n == 0 {
					return
				}
				check(err)
				binary.BigEndian.PutUint64(want, i*size)
				if !bytes.Equal(buf, want) {
					panic("wrong background payload")
				}
				bg.delivered.Add(size)
				if i == 0 {
					close(ready)
				}
			}
		}()
	} else {
		close(ready)
		close(bg.done)
	}
	if a != nil {
		go func() {
			defer close(bg.sent)
			buf := chunk()
			period := time.Duration(size * 8 * 1000 / mbps)
			start := time.Now()
			timer := time.NewTimer(0)
			defer timer.Stop()
			for i := uint64(0); ; i++ {
				select {
				case <-bg.stop:
					check(a.Close())
					return
				case <-timer.C:
				}
				binary.BigEndian.PutUint64(buf, i*size)
				n, err := a.Write(buf)
				check(err)
				if n != size {
					panic(io.ErrShortWrite)
				}
				timer.Reset(time.Until(start.Add(time.Duration(i+1) * period)))
			}
		}()
	} else {
		close(bg.sent)
	}
	select {
	case <-ready:
	case <-ctx.Done():
		panic(ctx.Err())
	}
	return bg
}

func (b *background) finish() {
	close(b.stop)
	<-b.sent
	<-b.done
}
