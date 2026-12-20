package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"time"

	"lquic-compare/internal/load"
	"lquic-compare/internal/peers"
)

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func arg(k string, d int) int {
	if e := os.Getenv(k); e != "" {
		v, err := strconv.Atoi(e)
		check(err)
		return v
	}
	return d
}

func trial(k string, n, size int, cert tls.Certificate, roots *x509.CertPool) {
	if size <= 0 || size%32768 != 0 {
		panic("SIZE must be a positive multiple of 32768")
	}
	payload := make([]byte, size)
	for i := 0; i < size; i += 8 {
		binary.BigEndian.PutUint64(payload[i:], uint64(i))
	}
	down := os.Getenv("DOWN") == "1"
	duplex := os.Getenv("DUPLEX") == "1"
	directions := 1
	if duplex {
		directions = 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	pair := peers.Connect(ctx, k, cert, roots)
	defer pair.Close()
	send, accept := pair.Send, pair.Accept
	write := func(s io.ReadWriteCloser, p []byte) {
		n, e := s.Write(p)
		check(e)
		if n != len(p) {
			panic("short")
		}
		check(s.Close())
	}

	read := func(s io.ReadWriteCloser, expected []byte, buf []byte) {
		for len(expected) > 0 {
			b := buf[:min(len(buf), len(expected))]
			_, e := io.ReadFull(s, b)
			check(e)
			if !bytes.Equal(b, expected[:len(b)]) {
				panic("payload")
			}
			expected = expected[len(b):]
		}
		if k, e := io.ReadFull(s, buf[:1]); k != 0 || e != io.EOF {
			panic("FIN")
		}
	}
	ack := []byte{42}
	bufIn := make([]byte, 32768)
	bufOut := make([]byte, 32768)
	exchange := func(s io.ReadWriteCloser, buf []byte) {
		sent := make(chan struct{})
		go func() { write(s, payload); close(sent) }()
		read(s, payload, buf)
		<-sent
	}
	done := make(chan struct{})
	serverCtx, stop := context.WithCancel(ctx)
	defer stop()
	warm := arg("WARM", 0)
	if accept != nil {
		go func() {
			defer close(done)
			for i := 0; ; i++ {
				s, e := accept(serverCtx)
				if e == context.Canceled && serverCtx.Err() == context.Canceled {
					return
				}
				check(e)
				if i == 0 {
					read(s, ack, bufIn)
					write(s, ack)
					continue
				}
				if duplex {
					exchange(s, bufIn)
				} else if down {
					read(s, ack, bufIn)
					write(s, payload)
				} else {
					read(s, payload, bufIn)
					write(s, ack)
				}
			}
		}()
	} else {
		close(done)
	}
	drain := func() {
		stop()
		<-done
	}
	if load.IsServer() {
		load.Serve(nil, pair.Server)
		pair.Remote.Drain(ctx, drain)
		return
	}
	s0, e := send(ctx)
	check(e)
	write(s0, ack)
	read(s0, ack, bufOut)
	transfer := func() {
		s, e := send(ctx)
		check(e)
		if duplex {
			exchange(s, bufOut)
		} else if down {
			write(s, ack)
			read(s, payload, bufOut)
		} else {
			write(s, payload)
			read(s, ack, bufOut)
		}
	}
	run := func(count, seconds int) int {
		if seconds == 0 {
			for range count {
				transfer()
			}
			return count
		}
		end := time.Now().Add(time.Duration(seconds) * time.Second)
		i := 0
		for time.Now().Before(end) {
			transfer()
			i++
		}
		return i
	}
	run(warm, arg("WARM_SECONDS", 0))
	if os.Getenv("PROFILE") != "" {
		defer startprof(os.Getenv("PROFILE"))()
	}
	before := pair.Stats()
	pair.Remote.Start()
	var m1, m2 runtime.MemStats
	runtime.ReadMemStats(&m1)
	cpu := load.ProcessCPU()
	start := time.Now()
	n = run(n, arg("SECONDS_RUN", 0))
	elapsed := time.Since(start)
	cpu = load.ProcessCPU() - cpu
	runtime.ReadMemStats(&m2)
	after := peers.Add(pair.Stats(), pair.Remote.End(n, 1))
	pair.Remote.Drain(ctx, drain)
	fmt.Printf("cpu_s=%.6f directions=%d ", cpu.Seconds(), directions)
	fmt.Printf("stack=%s down=%t n=%d body=%d alloc_B=%d allocs=%d gc=%d mbps=%.2f elapsed=%v pkts=%d wire_B=%d loss_delta=%d\n", k, down, n, size, (m2.TotalAlloc-m1.TotalAlloc)/uint64(n), (m2.Mallocs-m1.Mallocs)/uint64(n), m2.NumGC-m1.NumGC, 8*float64(n)*float64(size)*float64(directions)/elapsed.Seconds()/1e6, elapsed, after.Sent-before.Sent, after.Bytes-before.Bytes, int64(after.Lost)-int64(before.Lost))
}
func main() {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ts.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	for _, s := range os.Args[1:] {
		trial(s, arg("N", 1), arg("SIZE", 16<<20), cert, roots)
	}
}

func startprof(name string) func() {
	f, e := os.Create(name + ".cpu")
	check(e)
	if os.Getenv("LOCKS") != "" {
		runtime.SetMutexProfileFraction(10)
		runtime.SetBlockProfileRate(100000)
	}
	check(pprof.StartCPUProfile(f))
	return func() {
		pprof.StopCPUProfile()
		f.Close()
		runtime.GC()
		for _, key := range []string{"allocs", "mutex", "block"} {
			f, e := os.Create(name + "." + key)
			check(e)
			check(pprof.Lookup(key).WriteTo(f, 0))
			f.Close()
		}
	}
}
