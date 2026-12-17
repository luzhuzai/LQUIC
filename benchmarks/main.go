package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync"
	"time"

	l "github.com/luzhuzai/LQUIC"
	lh "github.com/luzhuzai/LQUIC/http3"
	ls "github.com/luzhuzai/LQUIC/server"
	q "github.com/quic-go/quic-go"
	qh "github.com/quic-go/quic-go/http3"
	"lquic-compare/internal/load"
)

type rt interface {
	http.RoundTripper
	Close() error
}

func check(e error) {
	if e != nil {
		panic(e)
	}
}
func trial(c, s string, v uint32, n, workers, size int, trailers bool, cert tls.Certificate, roots *x509.CertPool) error {
	payload := bytes.Repeat([]byte("A"), size)
	st := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}
	ct := &tls.Config{RootCAs: roots, NextProtos: []string{"h3"}}
	lc := &l.QUICConfig{EnablePerformanceStats: os.Getenv("COUNTERS") == "1"}
	check(l.ConfigureVersions(lc, v))
	static := os.Getenv("STATIC") == "1" || os.Getenv("MATCH") == "1"
	qc := &q.Config{Versions: []q.Version{q.Version(v)}}
	if m := arg("STREAMS", 0); m > 0 {
		lc.InitialMaxStreamsBidi = uint64(m)
		qc.MaxIncomingStreams = int64(m)
	}
	if os.Getenv("MATCH") == "1" {
		lc.MaxDatagramSize = 1200
		qc.InitialPacketSize = 1200
		qc.DisablePathMTUDiscovery = true
		qc.InitialStreamReceiveWindow = 1 << 20
		qc.MaxStreamReceiveWindow = 1 << 20
		qc.InitialConnectionReceiveWindow = 16 << 20
		qc.MaxConnectionReceiveWindow = 16 << 20
	}

	var seen sync.Map
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.RemoteAddr, true)
		data, err := io.ReadAll(r.Body)
		if err != nil || r.Method != "POST" || r.TLS.NegotiatedProtocol != "h3" || r.ProtoMajor != 3 || !bytes.Equal(data, payload) || r.Header.Get("X-Shared") != "comparison" || trailers && r.Trailer.Get("X-End") != "yes" {
			http.Error(w, "bad request "+fmt.Sprint(err), 400)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-Shared", "comparison")
		if trailers {
			w.Header().Set("Trailer", "X-End")
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		}
		w.Write(data)
		if trailers {
			w.Header().Set("X-End", "yes")
		}
	})
	addresses := func() int {
		count := 0
		seen.Range(func(k, v any) bool { count++; return true })
		return count
	}
	remote := load.Spawn()
	defer remote.Close()
	var addr string
	if remote != nil {
		addr = remote.Addr
	} else if s == "L" {
		ep, e := ls.New(ls.Config{TLSConfig: st, Addr: "127.0.0.1:0", QUICConfig: lc})
		check(e)
		check(ep.Start())
		addr = ep.Addr().String()
		srv := lh.NewServer(h, st, lc)
		if static {
			srv.QPACK = &lh.QPACKConfig{}
		}
		go srv.Serve(ep)
		defer srv.Close()
	} else {
		u, e := net.ListenPacket("udp4", "127.0.0.1:0")
		check(e)
		defer u.Close()
		addr = u.LocalAddr().String()
		srv := &qh.Server{TLSConfig: st, QUICConfig: qc.Clone(), Handler: h}
		go srv.Serve(u)
		defer srv.Close()
	}
	if load.IsServer() {
		load.Announce(addr)
		load.Serve(addresses, nil)
		return nil
	}
	connections, idle := arg("CONNECTIONS", 1), arg("IDLE", 0)
	active := connections - idle
	slow, delay := arg("SLOW", 0), time.Duration(arg("SLOW_MS", 0))*time.Millisecond
	if active < 1 || idle < 0 || active > workers || slow < 0 || slow > active || delay < 0 {
		panic("invalid connection mix")
	}
	clients := make([]rt, connections)
	for i := range clients {
		var client rt
		if c == "L" {
			tr := lh.NewTransport(ct, lc)
			if static {
				tr.QPACK = &lh.QPACKConfig{}
			}
			client = tr
		} else {
			client = &qh.Transport{TLSClientConfig: ct, QUICConfig: qc.Clone(), DisableCompression: true}
		}
		clients[i] = client
		defer client.Close()
	}
	path := "https://" + addr + "/echo"
	request := func(index int, first *time.Time) error {
		client := clients[index]
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, e := http.NewRequestWithContext(ctx, "POST", path, bytes.NewReader(payload))
		if e != nil {
			return e
		}
		req.Header.Set("X-Shared", "comparison")
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set("User-Agent", "compare")
		if trailers {
			req.Trailer = http.Header{"X-End": {"yes"}}
		}
		res, e := client.RoundTrip(req)
		*first = time.Now()
		if e != nil {
			return e
		}
		defer res.Body.Close()
		if index < slow {
			time.Sleep(delay)
		}
		got, e := io.ReadAll(res.Body)
		if e != nil {
			return e
		}
		if res.StatusCode != 200 || res.ProtoMajor != 3 || !bytes.Equal(got, payload) || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.TLS.NegotiatedProtocol != "h3" || res.Header.Get("X-Shared") != "comparison" || trailers && res.Trailer.Get("X-End") != "yes" {
			return fmt.Errorf("invalid response %v, %d bytes, %v, trailer %q", res.StatusCode, len(got), res.Header, res.Trailer.Get("X-End"))
		}
		return nil
	}
	rate := arg("RATE", 0)
	fmt.Printf("client=%s server=%s v=%08x c=%d n=%d body=%d trailer=%v rate=%d ", c, s, v, workers, n, size, trailers, rate)
	for i := range clients {
		if err := request(i, new(time.Time)); err != nil {
			return fmt.Errorf("warmup: %w", err)
		}
	}
	send := func(worker int, first *time.Time) error { return request(worker%active, first) }
	load.Warm(workers, arg("WARM", 0), rate, send)
	if os.Getenv("PROFILE") != "" {
		defer startprof(os.Getenv("PROFILE"))()
	}
	var sent, received, lost uint64
	tr, local := clients[0].(*lh.Transport)
	local = local && connections == 1
	if local {
		if st, ok := tr.ConnectionStats(addr); ok {
			sent, received, lost = st.PacketsSent, st.PacketsReceived, st.LostPackets
		}
	}
	remote.Start()
	elapsed, samples := load.Measure(workers, n, rate, send)
	n = samples.Count
	count := connections
	if remote != nil {
		remote.End(n, connections)
	} else {
		count = addresses()
	}
	if count != connections {
		panic("connection changed")
	}
	if local {
		if st, ok := tr.ConnectionStats(addr); ok {
			if p := st.Performance; p != nil {
				fmt.Printf("queue_high=%d full=%d flow=%d cwnd=%d pacing=%d queue_max=%v timer_max=%v read_max=%v write_max=%v socket_max=%v ack_only=%d empty_fin=%d frames=%d pto=%d rcvbuf=%d ", p.QueueHigh, p.QueueFull, p.FlowBlocked, p.CongestionBlocked, p.PacingBlocked, p.QueueDelay.Max, p.AlarmDelay.Max, p.ReadWait.Max, p.WriteWait.Max, p.SocketWrite.Max, p.ACKOnly, p.EmptyFIN, p.Frames, st.PTOProbes, st.SocketBuffers.ReadActual)
			}
			fmt.Printf("mtu=%d pkts=%.3f lost=%d ", st.MaxPacketSize, float64(st.PacketsSent-sent+st.PacketsReceived-received)/float64(n), st.LostPackets-lost)
		}
	}
	if connections > 1 {
		totals := make([]int, active)
		for j, v := range samples.WorkerCounts {
			totals[j%active] += v
		}
		lowest, highest, sumSquares := n, 0, 0.0
		for _, v := range totals {
			lowest = min(lowest, v)
			highest = max(highest, v)
			sumSquares += float64(v) * float64(v)
		}
		fmt.Printf("active=%d idle=%d slow=%d min_completed=%d max_completed=%d jain=%.6f ", active, idle, slow, lowest, highest, float64(n)*float64(n)/(float64(active)*sumSquares))
	}
	fmt.Printf("addresses=%d ", count)
	load.Report(elapsed, samples)
	return nil
}
func main() {
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ts.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	if len(os.Args) == 1 {
		var failed bool
		for _, v := range []uint32{l.QUICVersion1, l.QUICVersion2} {
			for _, s := range []string{"L", "Q"} {
				for _, tr := range []bool{false, true} {
					c := "L"
					if s == c {
						c = "Q"
					}
					if err := trial(c, s, v, 64, 8, 16384, tr, cert, roots); err != nil {
						fmt.Println(err)
						failed = true
					}
				}
			}
		}
		if failed {
			os.Exit(1)
		}
		return
	}
	if os.Getenv("V2") == "1" {
		for _, s := range []string{"Q", "L"} {
			check(trial(s, s, l.QUICVersion2, 64, 8, 16384, true, cert, roots))
		}
		return
	}
	n, size := 5000, 1024
	if os.Getenv("LARGE") == "1" {
		n, size = 256, 65536
	}
	n = arg("N", n)
	size = arg("SIZE", size)
	workers := arg("C", 16)
	for _, s := range os.Args[1:] {
		if s != "L" && s != "Q" && s != "LQ" && s != "QL" {
			panic("use L, Q, LQ, QL")
		}
		check(trial(s[:1], s[len(s)-1:], l.QUICVersion1, n, workers, size, false, cert, roots))
	}
}

func arg(k string, d int) int {
	if e := os.Getenv(k); e != "" {
		i, err := strconv.Atoi(e)
		check(err)
		return i
	}
	return d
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
