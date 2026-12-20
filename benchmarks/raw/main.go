package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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

func trial(k string, n, workers, size int, cert tls.Certificate, roots *x509.CertPool) {
	payload := bytes.Repeat([]byte("a"), size)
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
	read := func(s io.ReadWriteCloser) []byte {
		p, e := io.ReadAll(s)
		check(e)
		if !bytes.Equal(p, payload) {
			panic("data")
		}
		return p
	}
	var bg *background
	if mbps := arg("BACKGROUND", 0); mbps != 0 {
		bg = startBackground(ctx, send, accept, mbps, os.Getenv("BACKGROUND_DOWN") == "1")
	}
	warm := arg("WARM", 0)
	serverCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan struct{})
	if accept != nil {
		go func() {
			defer close(done)
			for {
				s, e := accept(serverCtx)
				if serverCtx.Err() == context.Canceled && e == context.Canceled {
					return
				}
				check(e)
				go func() { write(s, read(s)) }()
			}
		}()
	} else {
		close(done)
	}
	drain := func() {
		stop()
		<-done
		if bg != nil {
			bg.finish()
		}
	}
	if load.IsServer() {
		load.Serve(nil, func() load.Counters {
			st := pair.Server()
			if bg != nil {
				st.Background = bg.delivered.Load()
			}
			return st
		})
		pair.Remote.Drain(ctx, drain)
		return
	}
	once := func() { s, e := send(ctx); check(e); write(s, payload); read(s) }
	once()
	do := func(int, *time.Time) error { once(); return nil }
	rate := arg("RATE", 0)
	load.Warm(workers, warm, rate, do)
	before := pair.Stats()
	pair.Remote.Start()
	var base uint64
	if bg != nil {
		base = bg.delivered.Load()
	}
	elapsed, samples := load.Measure(workers, n, rate, do)
	var delivered uint64
	if bg != nil {
		delivered = bg.delivered.Load() - base
	}
	after := pair.Stats()
	serverStats := pair.Remote.End(samples.Count, 1)
	after = peers.Add(after, serverStats)
	pair.Remote.Drain(ctx, drain)
	if bg != nil {
		fmt.Printf("background_mbps=%.3f ", float64(delivered+serverStats.Background)*8/elapsed.Seconds()/1e6)
	}
	n = samples.Count
	fmt.Printf("client=%s server=%s c=%d n=%d body=%d pkts=%.2f wire_B=%.1f loss_delta=%d ", k[:1], k[len(k)-1:], workers, n, size, float64(after.Sent-before.Sent)/float64(n), float64(after.Bytes-before.Bytes)/float64(n), int64(after.Lost)-int64(before.Lost))
	load.Report(elapsed, samples)
}
func main() {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ts.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	for _, s := range os.Args[1:] {
		trial(s, arg("N", 5000), arg("C", 16), arg("SIZE", 1024), cert, roots)
	}
}
