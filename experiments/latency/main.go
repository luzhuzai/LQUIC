// Command latency runs the local, instrumented HTTP/3 scheduling experiment.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strconv"
	"sync"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
)

type settings struct {
	n, warm, rate, workers, size int
	spin                         time.Duration
}

func (c settings) validate() error {
	if c.n < 1 || c.n > 1_000_000 || c.warm < 1 || c.warm > 1_000_000 {
		return errors.New("n and warm must be in [1, 1000000]")
	}
	if c.rate < 1 || c.rate > 1_000_000 || c.workers < 1 || c.workers > 1024 {
		return errors.New("rate must be in [1, 1000000] and workers in [1, 1024]")
	}
	if c.size < 0 || c.size > 1<<20 || c.spin < 0 {
		return errors.New("size must be in [0, 1048576] and spin nonnegative")
	}
	return nil
}

func main() {
	var c settings
	flag.IntVar(&c.n, "n", 3000, "number of scheduled requests")
	flag.IntVar(&c.rate, "rate", 2000, "planned requests per second")
	flag.IntVar(&c.warm, "warm", 32, "verified warm-up requests on the same connection")
	flag.IntVar(&c.workers, "workers", 16, "maximum concurrent requests")
	flag.IntVar(&c.size, "size", 1024, "echo payload bytes")
	flag.DurationVar(&c.spin, "spin", time.Millisecond, "busy-wait for the final part of each interval (0 disables)")
	path := flag.String("csv", "", "new file for per-request trace, optional")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	r, err := run(context.Background(), c)
	if err == nil && *path != "" {
		err = r.save(*path)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	r.report(os.Stdout)
}

func run(ctx context.Context, c settings) (*result, error) {
	if err := c.validate(); err != nil {
		return nil, err
	}
	r := newResult(c)
	// Use httptest only for an in-memory loopback certificate and trust anchor.
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	tlsCfg := http3.ConfigureTLSConfig(&tls.Config{Certificates: ts.TLS.Certificates})
	ts.Close()
	serverCfg := &lquic.QUICConfig{StreamTrace: r.trace(false)}
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: tlsCfg, QUICConfig: serverCfg})
	if err != nil {
		return nil, err
	}
	if err = ep.Start(); err != nil {
		return nil, err
	}
	defer ep.Close()
	payload := bytes.Repeat([]byte("A"), c.size)
	srv := http3.NewServer(echo(payload), tlsCfg, serverCfg)
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	go func() {
		if err := srv.Serve(ep); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cancel(err)
		}
	}()
	defer srv.Close()
	tr := http3.NewTransport(&tls.Config{RootCAs: roots}, &lquic.QUICConfig{StreamTrace: r.trace(true)})
	defer tr.Close()
	url := "https://" + ep.Addr().String() + "/echo"
	for i := range c.warm {
		if _, err := exchange(ctx, tr, url, payload); err != nil {
			return nil, fmt.Errorf("warmup %d: %w", i, err)
		}
	}

	if err = r.measure(ctx, func(ctx context.Context) (time.Time, error) {
		return exchange(ctx, tr, url, payload)
	}); err != nil {
		return nil, err
	}
	if stats := srv.Stats(); stats.Connections != 1 || stats.AdmittedRequests != uint64(c.warm+c.n) || stats.RejectedRequests != 0 {
		return nil, fmt.Errorf("unexpected HTTP/3 admission: %+v", stats)
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return r, nil
}

func echo(payload []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, req *http.Request) {
		data, err := io.ReadAll(req.Body)
		if err != nil || req.Method != http.MethodPost || req.ProtoMajor != 3 || req.TLS == nil ||
			req.TLS.NegotiatedProtocol != "h3" || req.Header.Get("X-Shared") != "comparison" || !bytes.Equal(data, payload) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Shared", "comparison")
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		_, _ = w.Write(data)
	}
}

func exchange(parent context.Context, tr http.RoundTripper, url string, payload []byte) (time.Time, error) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("X-Shared", "comparison")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "compare")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		return time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 3 || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 ||
		resp.TLS.NegotiatedProtocol != "h3" || resp.Header.Get("X-Shared") != "comparison" || !bytes.Equal(got, payload) {
		return time.Time{}, fmt.Errorf("invalid echo: status=%d size=%d", resp.StatusCode, len(got))
	}
	return time.Now(), nil
}

// A single clock drives an absolute timeline. Waiting for an available worker
// never moves later deadlines or drops arrivals. Count the wait in T1 - T0.
func (r *result) measure(parent context.Context, send func(context.Context) (time.Time, error)) error {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	jobs := make(chan int)
	var ready, workers sync.WaitGroup
	ready.Add(r.workers)
	for range r.workers {
		workers.Go(func() {
			ready.Done()
			for i := range jobs {
				s := &r.samples[i]
				s.at[1].Store(time.Since(r.epoch).Nanoseconds())
				verified, err := send(context.WithValue(ctx, sampleKey{}, s))
				if err != nil {
					cancel(fmt.Errorf("request %d: %w", i, err))
					return
				}
				s.at[9].Store(verified.Sub(r.epoch).Nanoseconds())
			}
		})
	}
	ready.Wait()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	single := runtime.GOMAXPROCS(0) == 1
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	cpu := processCPU()
	start := time.Now()
schedule:
	for i := range r.n {
		due := start.Add(time.Duration(i) * time.Second / time.Duration(r.rate))
		r.samples[i].at[0].Store(due.Sub(r.epoch).Nanoseconds())
		if wait := time.Until(due) - r.spin; wait > 0 {
			timer.Reset(wait)
			select {
			case <-timer.C:
			case <-ctx.Done():
				break schedule
			}
		}
		for time.Until(due) > 0 {
			if ctx.Err() != nil {
				break schedule
			}
			if single {
				runtime.Gosched()
			}
		}
		select {
		case jobs <- i:
		case <-ctx.Done():
			break schedule
		}
	}
	close(jobs)
	workers.Wait()
	r.elapsed = time.Since(start)
	r.cpu = processCPU() - cpu
	runtime.ReadMemStats(&after)
	r.pause = after.PauseTotalNs - before.PauseTotalNs
	r.gc = after.NumGC - before.NumGC
	end := time.Now()
	r.history = pauseHistory(start.UnixNano(), end.UnixNano(), end.Sub(start), r.gc, &after)
	r.allocated = after.TotalAlloc - before.TotalAlloc
	return context.Cause(ctx)
}
