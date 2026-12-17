package http3

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/server"
)

// TestHTTP3Soak stresses stream retirement, cumulative flow control, QPACK
// feedback and pool reuse on a single verified loopback connection. Example:
//
//	LQUIC_H3_SOAK_REQUESTS=10000 go test -run '^TestHTTP3Soak$' -count=1 -timeout=6m -v ./http3
func TestHTTP3Soak(t *testing.T) {
	raw := os.Getenv("LQUIC_H3_SOAK_REQUESTS")
	if raw == "" {
		t.Skip("set LQUIC_H3_SOAK_REQUESTS to run the HTTP/3 soak test")
	}
	count, err := strconv.Atoi(raw)
	if err != nil || count < 1 || count > 1_000_000 {
		t.Fatal("LQUIC_H3_SOAK_REQUESTS must be an integer in [1, 1000000]")
	}

	ep, srv, tr, closePair := soakEndpoints(t, http.HandlerFunc(soakEcho))
	defer closePair()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	base := "https://" + ep.Addr().String()
	peer, err := soakExchange(ctx, tr, base, "warmup")
	if err != nil {
		t.Fatal("warmup:", err)
	}

	workers := min(16, count)
	latency := make([]time.Duration, count)
	var failed atomic.Int64
	var first sync.Once
	var firstError error
	start := time.Now()
	var wg sync.WaitGroup
	for worker := range workers {
		wg.Go(func() {
			for i := worker; i < count && ctx.Err() == nil; i += workers {
				begin := time.Now()
				got, err := soakExchange(ctx, tr, base, strconv.Itoa(i))
				if err == nil && got != peer {
					err = fmt.Errorf("connection changed from %p to %p", peer, got)
				}
				if err != nil {
					first.Do(func() { firstError = fmt.Errorf("request %d: %w", i, err) })
					if failed.Add(1) >= int64(workers) {
						cancel() // avoid repeatedly dialing after a connection failure
					}
					continue
				}
				latency[i] = time.Since(begin)
			}
		})
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("HTTP/3 soak workers failed to exit after cancellation")
		}
	}
	elapsed := time.Since(start)
	slices.Sort(latency)
	startOK, _ := slices.BinarySearch(latency, time.Nanosecond)
	samples := latency[startOK:]
	percentile := func(p int) time.Duration {
		if len(samples) == 0 {
			return 0
		}
		return samples[(len(samples)*p-1)/100]
	}
	skipped := count - len(samples) - int(failed.Load())
	t.Logf("workers=%d requested=%d succeeded=%d failed=%d unattempted=%d elapsed=%v rate=%.1f req/s p50=%v p95=%v p99=%v",
		workers, count, len(samples), failed.Load(), skipped, elapsed, float64(len(samples))/elapsed.Seconds(),
		percentile(50), percentile(95), percentile(99))
	if len(samples) != count {
		t.Fatalf("incomplete soak: first failure=%v connection=%v context=%v", firstError, peer.conn.Err(), ctx.Err())
	}
	awaitH3State(t, ctx, func() bool { return srv.Stats().ActiveRequests == 0 })
	if stats := srv.Stats(); stats.AdmittedRequests != uint64(count)+1 || stats.RejectedRequests != 0 || stats.Connections != 1 {
		t.Fatalf("admission after warmup plus %d exchanges: %+v", count, stats)
	}
	if stats, ok := tr.ConnectionStats(ep.Addr().String()); !ok || stats.PacketsReceived == 0 || stats.PacketsSent == 0 {
		t.Fatalf("missing QUIC stats: %+v", stats)
	} else {
		t.Logf("packets sent=%d received=%d losses=%d PTO=%d smoothed RTT=%v", stats.PacketsSent, stats.PacketsReceived, stats.LostPackets, stats.PTOProbes, stats.SmoothedRTT)
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	cc := tr.pool[ep.Addr().String()]
	if len(tr.conns) != 1 || len(tr.pool) != 1 || cc == nil || cc.peer != peer {
		t.Fatalf("warm connection not retained: pool=%d live=%d", len(tr.pool), len(tr.conns))
	}
}

func soakEcho(w http.ResponseWriter, req *http.Request) {
	id := req.Header.Get("X-Soak-ID")
	if id == "" || req.Method != http.MethodPost || req.URL.Path != "/echo/"+id || req.TLS == nil || req.TLS.NegotiatedProtocol != alpnH3 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	w.Header().Set("X-Soak-ID", id)
	w.Header().Set("Trailer", "X-Soak-Result")
	n, err := io.CopyBuffer(w, req.Body, make([]byte, 512))
	if err == nil && req.Trailer.Get("X-Soak-End") == id {
		w.Header().Set("X-Soak-Result", fmt.Sprintf("%s/%d", id, n))
	}
}

func soakExchange(parent context.Context, tr *Transport, base, id string) (*peerControlState, error) {
	return soakPart(parent, tr, base, id, strings.Repeat("LQUIC/h3", 64))
}

func soakPart(parent context.Context, tr *Transport, base, id, part string) (*peerControlState, error) {
	ctx, cancel := context.WithTimeout(parent, 12*time.Second)
	defer cancel()
	// A non-seekable body produces multiple DATA frames without a known
	// Content-Length. Check all bytes and both directions' trailing fields.
	body := io.MultiReader(strings.NewReader(id+":"), strings.NewReader(part), strings.NewReader(part))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/echo/"+id, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Soak-ID", id)
	req.Trailer = http.Header{"X-Soak-End": {id}}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.NegotiatedProtocol != alpnH3 || resp.ProtoMajor != 3 {
		return nil, fmt.Errorf("missing verified TLS chain or h3 ALPN")
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Soak-ID") != id {
		return nil, fmt.Errorf("status=%d response id=%q", resp.StatusCode, resp.Header.Get("X-Soak-ID"))
	}
	want := id + ":" + part + part
	data, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(want)+1)))
	if err != nil {
		return nil, err
	}
	trailer := resp.Trailer.Get("X-Soak-Result")
	if string(data) != want || trailer != fmt.Sprintf("%s/%d", id, len(want)) {
		return nil, fmt.Errorf("unexpected response: length=%d trailer=%q", len(data), trailer)
	}
	return resp.Body.(*messageBody).peer, nil
}

func soakEndpoints(t *testing.T, handler http.Handler) (*server.Server, *Server, *Transport, func()) {
	t.Helper()
	// Use httptest only as a source of a matching certificate and private
	// key. All exchanges below use the LQUIC UDP endpoint and the h3 ALPN.
	identity := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(identity.Certificate())
	tlsConfig := ConfigureTLSConfig(&tls.Config{Certificates: identity.TLS.Certificates})
	identity.Close()
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: tlsConfig})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	srv := NewServer(handler, tlsConfig, nil)
	srv.ReadBodyTimeout, srv.WriteTimeout = 10*time.Second, 10*time.Second
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = srv.Serve(ep) }()
	tr := NewTransport(&tls.Config{RootCAs: roots}, nil)
	return ep, srv, tr, func() {
		_ = tr.Close()
		_ = ep.Close()
		select {
		case <-stopped:
		case <-time.After(3 * time.Second):
			t.Error("HTTP/3 soak endpoint did not stop")
		}
	}
}
