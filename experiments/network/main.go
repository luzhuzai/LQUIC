// Command netprobe compares verified QUIC uploads on a private test network.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"runtime"
	"runtime/debug"
	"time"

	l "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/server"
	q "github.com/quic-go/quic-go"
)

type machine struct {
	BulkReceive                      bool `json:",omitempty"`
	OS, Arch, Go, BootHash, Revision string
	Dirty                            bool
	Procs                            int
}

func identity() machine {
	m := machine{Dirty: true, OS: runtime.GOOS, Arch: runtime.GOARCH, Go: runtime.Version(), Procs: runtime.GOMAXPROCS(0)}
	if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil && len(b) >= 36 {
		m.BootHash = fmt.Sprintf("%x", sha256.Sum256(b))
	}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			switch s.Key {
			case "vcs.revision":
				m.Revision = s.Value
			case "vcs.modified":
				m.Dirty = s.Value != "false"
			}
		}
	}
	return m
}

type receipt struct {
	Server machine
	Bytes  int64
	Digest [sha256.Size]byte
}

type stats struct {
	Packets, Lost, Window uint64
	RTT                   time.Duration
	Version               uint32
	ActiveController      string
	Switches              uint64
}

type result struct {
	Client, Server                       machine
	Sender, Receiver, Controller, SHA256 string
	Handshake, WarmElapsed, Elapsed      time.Duration
	Bytes                                int64
	Stats                                stats
	Relay                                impairmentStats
}

type config struct {
	bulkReceive                    bool
	traceFile                      string
	side, peer, cc, name           string
	addr                           netip.AddrPort
	version                        uint32
	warm, duration, timeout, delay time.Duration
	loss                           float64
	seed                           int64
}

func main() {
	addr := flag.String("addr", "127.0.0.1:4433", "numeric UDP address and port")
	serve := flag.Bool("serve", false, "listen for trials instead of uploading")
	cert := flag.String("cert", "", "server certificate or client trust anchor (PEM)")
	key := flag.String("key", "", "server private key (PEM)")
	version := flag.Int("version", 1, "pin QUIC 1 or 2 (default 1 on sender, both on receiver)")
	var cfg config
	flag.BoolVar(&cfg.bulkReceive, "bulk-receive", false, "diagnostic LQUIC receiver with bounded adaptive stream credit")
	flag.StringVar(&cfg.traceFile, "handshake-qlog", "", "capture the first LQUIC handshake during a diagnostic run")
	flag.StringVar(&cfg.side, "side", "L", "L for LQUIC, Q for quic-go")
	flag.StringVar(&cfg.peer, "peer", "", "receiver L or Q, defaults to -side")
	flag.StringVar(&cfg.name, "name", "localhost", "server certificate name")
	flag.StringVar(&cfg.cc, "cc", "newreno", "LQUIC upload controller")
	flag.DurationVar(&cfg.warm, "warm", 10*time.Second, "warm-up on first stream")
	flag.DurationVar(&cfg.duration, "duration", 60*time.Second, "minimum upload duration on second stream")
	flag.DurationVar(&cfg.timeout, "timeout", 3*time.Minute, "per-connection timeout, including handshake and warm-up")
	flag.DurationVar(&cfg.delay, "delay", 0, "added upload delay (user-space relay)")
	flag.Float64Var(&cfg.loss, "loss", 0, "fraction of upstream datagrams dropped")
	flag.Int64Var(&cfg.seed, "seed", 9369, "loss sequence seed")
	flag.Parse()
	var err error
	cfg.addr, err = netip.ParseAddrPort(*addr)
	if err != nil || cfg.addr.Port() == 0 || cfg.addr.Addr().IsUnspecified() || cfg.addr.Addr().IsMulticast() {
		log.Fatal("use a unicast IP:port")
	}
	if cfg.bulkReceive && (!*serve || cfg.side != "L") {
		log.Fatal("bulk-receive requires an LQUIC receiver")
	}
	if cfg.peer == "" {
		cfg.peer = cfg.side
	}
	if cfg.peer != "L" && cfg.peer != "Q" || *serve && cfg.peer != cfg.side {
		log.Fatal("invalid peer implementation")
	}
	if *version != 1 && *version != 2 || cfg.side != "L" && cfg.side != "Q" || cfg.warm <= 0 || cfg.duration <= 0 ||
		cfg.warm >= cfg.timeout || cfg.duration >= cfg.timeout-cfg.warm || !(cfg.loss >= 0 && cfg.loss < 1) || cfg.delay < 0 || cfg.delay > time.Second {
		log.Fatal("invalid version, implementation, durations or loss")
	}
	if cfg.traceFile != "" && cfg.side != "L" {
		log.Fatal("handshake-qlog requires an LQUIC endpoint")
	}
	cfg.version = map[int]uint32{1: l.QUICVersion1, 2: l.QUICVersion2}[*version]
	tc := &tls.Config{NextProtos: []string{"netprobe-" + cfg.peer + "-1"}, MinVersion: tls.VersionTLS13}
	if *serve {
		pinned := false
		flag.Visit(func(f *flag.Flag) {
			if f.Name == "version" {
				pinned = true
			}
		})
		if !pinned {
			cfg.version = 0 // receive both versions unless explicitly pinned
		}
		pair, err := tls.LoadX509KeyPair(*cert, *key)
		if err != nil {
			log.Fatal(err)
		}
		tc.Certificates = []tls.Certificate{pair}
		log.Fatal(listen(cfg, tc))
	}
	pem, err := os.ReadFile(*cert)
	if err != nil {
		log.Fatal(err)
	}
	tc.ServerName = cfg.name
	tc.RootCAs = x509.NewCertPool()
	if !tc.RootCAs.AppendCertsFromPEM(pem) {
		log.Fatal("invalid CA bundle")
	}
	r, err := trial(cfg, tc)
	if err != nil {
		log.Fatal(err)
	}
	if err = json.NewEncoder(os.Stdout).Encode(r); err != nil {
		log.Fatal(err)
	}
}

type streamFunc func(context.Context) (io.ReadWriteCloser, error)

// Serve trials sequentially. The client closes the connection after reading
// the second receipt so its peer cannot lose the final FIN to an early close.
func listen(cfg config, tc *tls.Config) error {
	host := identity()
	var accept func() (streamFunc, func(), error)
	if cfg.side == "L" {
		trace, err := newTrace(cfg.traceFile)
		if err != nil {
			return err
		}
		defer trace.finish()
		conf := &l.QUICConfig{QLog: trace.recorder}
		if cfg.bulkReceive {
			// Keep initial flow control credit identical and allow growth
			// only after sustained application reads on a measured path.
			conf.MaxStreamBufferedBytes = 4 << 20
			conf.AutoTuneReceiveWindow = true
			conf.QuarterWindowUpdates = true
			host.BulkReceive = true
		}
		if cfg.version != 0 {
			if err := l.ConfigureVersions(conf, cfg.version); err != nil {
				return err
			}
		}
		s, err := server.New(server.Config{Addr: cfg.addr.String(), TLSConfig: tc, QUICConfig: conf, MaxConnections: 16})
		if err != nil {
			return err
		}
		if err = s.Start(); err != nil {
			return err
		}
		defer s.Close()
		accept = func() (streamFunc, func(), error) {
			c, e := s.Accept(context.Background())
			if e != nil {
				return nil, nil, e
			}
			return func(ctx context.Context) (io.ReadWriteCloser, error) {
				if e := errors.Join(l.AwaitHandshake(ctx, c), trace.finish()); e != nil {
					return nil, e
				}
				return c.AcceptStream(ctx)
			}, func() { _ = c.CloseWithError(1, "trial aborted") }, nil
		}
	} else {
		versions := []q.Version{q.Version1, q.Version2}
		if cfg.version != 0 {
			versions = []q.Version{q.Version(cfg.version)}
		}
		s, err := q.ListenAddr(cfg.addr.String(), tc, &q.Config{Versions: versions})
		if err != nil {
			return err
		}
		defer s.Close()
		accept = func() (streamFunc, func(), error) {
			c, e := s.Accept(context.Background())
			if e != nil {
				return nil, nil, e
			}
			return func(ctx context.Context) (io.ReadWriteCloser, error) { return c.AcceptStream(ctx) }, func() { _ = c.CloseWithError(1, "trial aborted") }, nil
		}
	}
	log.Printf("listening on %v (%s)", cfg.addr, cfg.side)
	for {
		next, abort, err := accept()
		if err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
		stop := context.AfterFunc(ctx, abort)
		err = receive(ctx, next, host)
		if stop() && err != nil {
			abort()
		}
		cancel()
		if err != nil {
			log.Printf("receive: %v", err)
		}
	}
}

func receive(ctx context.Context, next streamFunc, host machine) error {
	for range 2 {
		s, err := next(ctx)
		if err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(h, s)
		if err != nil {
			return err
		}
		if err = json.NewEncoder(s).Encode(receipt{host, n, [sha256.Size]byte(h.Sum(nil))}); err != nil {
			return err
		}
		if err = s.Close(); err != nil {
			return err
		}
	}
	return nil
}

func dial(ctx context.Context, cfg config, tc *tls.Config) (streamFunc, func() stats, func(), error) {
	if cfg.side == "Q" {
		qc := &q.Config{Versions: []q.Version{q.Version(cfg.version)}}
		if cfg.delay > 0 || cfg.loss > 0 {
			qc.InitialPacketSize, qc.DisablePathMTUDiscovery = 1200, true
		}
		c, err := q.DialAddr(ctx, cfg.addr.String(), tc, qc)
		if err != nil {
			return nil, nil, nil, err
		}
		return func(ctx context.Context) (io.ReadWriteCloser, error) { return c.OpenStreamSync(ctx) }, func() stats {
			s := c.ConnectionStats()
			return stats{Packets: s.PacketsSent, Lost: s.PacketsLost, Window: s.CongestionWindow,
				RTT: s.SmoothedRTT, Version: uint32(c.ConnectionState().Version), ActiveController: "quic-go-default"}
		}, func() { _ = c.CloseWithError(0, "") }, nil
	}
	trace, err := newTrace(cfg.traceFile)
	if err != nil {
		return nil, nil, nil, err
	}
	defer trace.finish()
	conf := &l.QUICConfig{CongestionControl: cfg.cc, QLog: trace.recorder}
	if cfg.delay > 0 || cfg.loss > 0 {
		// A loopback MTU probe cannot measure the relay's outer path.
		conf.MaxDatagramSize = 1200
	}
	if err := l.ConfigureVersions(conf, cfg.version); err != nil {
		return nil, nil, nil, err
	}
	cl, err := client.New(client.Config{RemoteAddr: cfg.addr.String(), TLSConfig: tc, QUICConfig: conf})
	if err != nil {
		return nil, nil, nil, err
	}
	if err = errors.Join(cl.ConnectContext(ctx), trace.finish()); err != nil {
		cl.Close()
		return nil, nil, nil, err
	}
	c, err := cl.Conn()
	if err != nil {
		cl.Close()
		return nil, nil, nil, err
	}
	return func(ctx context.Context) (io.ReadWriteCloser, error) { return c.OpenStreamSync(ctx) }, func() stats {
		s := c.Stats()
		return stats{Packets: s.PacketsSent, Lost: s.LostPackets, Window: uint64(s.CongestionWindow),
			RTT: s.SmoothedRTT, Version: s.Version, ActiveController: s.ActiveCongestionControl, Switches: s.CongestionSwitches}
	}, func() { _ = cl.Close() }, nil
}

func trial(cfg config, tc *tls.Config) (r result, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), cfg.timeout)
	defer cancel()
	r.Client = identity()
	r.Sender, r.Receiver = cfg.side, cfg.peer
	r.Controller = "quic-go-default"
	if cfg.side == "L" {
		r.Controller = cfg.cc
	}
	if cfg.delay > 0 || cfg.loss > 0 {
		addr, finish, e := relay(cfg)
		if e != nil {
			return r, e
		}
		cfg.addr = addr
		defer func() {
			var relayErr error
			r.Relay, relayErr = finish()
			err = errors.Join(err, relayErr)
		}()
	}
	start := time.Now()
	open, read, closeConn, err := dial(ctx, cfg, tc)
	if err != nil {
		return r, err
	}
	r.Handshake = time.Since(start)
	stop := context.AfterFunc(ctx, closeConn)
	defer func() {
		if stop() {
			closeConn()
		}
	}()
	for i, d := range []time.Duration{cfg.warm, cfg.duration} {
		s, e := open(ctx)
		if e != nil {
			return r, e
		}
		rec, elapsed, e := upload(s, d)
		if e != nil {
			return r, e
		}
		if i == 0 {
			r.Server, r.WarmElapsed = rec.Server, elapsed
		} else {
			if r.Server != rec.Server {
				return r, fmt.Errorf("server changed")
			}
			r.Bytes, r.Elapsed, r.Stats = rec.Bytes, elapsed, read()
			r.SHA256 = fmt.Sprintf("%x", rec.Digest)
			if r.Stats.Version != cfg.version {
				return r, fmt.Errorf("negotiated version %#x, requested %#x", r.Stats.Version, cfg.version)
			}
		}
	}
	return r, ctx.Err()
}

func upload(stream io.ReadWriteCloser, d time.Duration) (receipt, time.Duration, error) {
	var rec receipt
	h := sha256.New()
	writer := io.MultiWriter(stream, h)
	block := make([]byte, 32<<10)
	var n int64
	start := time.Now()
	for time.Since(start) < d || n == 0 {
		// Each chunk has its own sequence number. Swapping whole chunks must fail.
		binary.BigEndian.PutUint64(block, uint64(n))
		written, err := writer.Write(block)
		if err != nil {
			return rec, 0, err
		}
		n += int64(written)
	}
	if err := stream.Close(); err != nil {
		return rec, 0, err
	}
	raw, err := io.ReadAll(io.LimitReader(stream, 4097))
	if err != nil {
		return rec, 0, err
	}
	if len(raw) > 4096 {
		return rec, 0, fmt.Errorf("receipt too large")
	}
	if err = json.Unmarshal(raw, &rec); err != nil {
		return rec, 0, err
	}
	if n != rec.Bytes || rec.Digest != [sha256.Size]byte(h.Sum(nil)) {
		return rec, 0, fmt.Errorf("receipt mismatch after %d bytes", n)
	}
	return rec, time.Since(start), nil
}
