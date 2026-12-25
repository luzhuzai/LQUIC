// Command scale measures verified QUIC stream echoes across a fixed set of
// loopback connections, including setup, sustained operation and reclamation.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type settings struct {
	Impl, EchoMode                                  string
	Connections, Workers, PacketWorkers, Cycles     int
	Warm, Duration, Pause, Sample, Deadline, Settle time.Duration
	ResidualMiB, GrowthMiB                          int64
	PreflightOnly                                   bool
}

func defaults() settings {
	return settings{Impl: "lquic", EchoMode: boundedEcho, Connections: 4, Workers: 4, Cycles: 1, Warm: time.Second, Duration: 2 * time.Second,
		Pause: 100 * time.Millisecond, Sample: time.Minute, Deadline: 10 * time.Second, Settle: 15 * time.Second,
		ResidualMiB: 32, GrowthMiB: 128}
}

func (c settings) validate() error {
	switch {
	case c.Impl != "lquic" && c.Impl != "quic-go":
		return errors.New("choose lquic or quic-go")
	case c.EchoMode != boundedEcho && c.EchoMode != perConnectionEcho:
		return errors.New("invalid echo server mode")
	case c.PacketWorkers < 0 || c.PacketWorkers > 1024 || (c.Impl != "lquic" && c.PacketWorkers != 0):
		return errors.New("packet-workers is an LQUIC-only option in 0..1024")
	case c.Connections < 1 || c.Connections > 10000 || c.Workers < 1 || c.Workers > 128 || c.Cycles < 1 || c.Cycles > 1000:
		return errors.New("invalid connection, worker or cycle count")
	case c.Duration <= 0 || c.Duration > 168*time.Hour || c.Warm <= 0 || c.Warm > time.Hour || c.Deadline <= 0 || c.Deadline > time.Minute ||
		c.Pause < 0 || c.Pause > time.Minute || c.Sample < time.Second || c.Settle <= 0 || c.Settle > 5*time.Minute:
		return errors.New("invalid time settings")
	case c.ResidualMiB < 0 || c.GrowthMiB < 0 || c.ResidualMiB > 1<<20 || c.GrowthMiB > 1<<20:
		return errors.New("invalid heap growth limits")
	}
	return nil
}

func main() {
	c := defaults()
	flag.StringVar(&c.Impl, "impl", c.Impl, "lquic or quic-go")
	flag.StringVar(&c.EchoMode, "echo-mode", c.EchoMode, "bounded-v1 or per-connection-v1 (reproduction only)")
	flag.IntVar(&c.Connections, "connections", c.Connections, "simultaneous connections on 127.0.0.1 (1..10000)")
	flag.IntVar(&c.Workers, "workers", c.Workers, "concurrent client operations (1..128)")
	flag.IntVar(&c.PacketWorkers, "packet-workers", 0, "LQUIC server packet workers (0 selects the default)")
	flag.IntVar(&c.Cycles, "cycles", c.Cycles, "full setup/measurement/close cycles (1..1000)")
	flag.DurationVar(&c.Warm, "warm", c.Warm, "minimum warm-up after setup")
	flag.DurationVar(&c.Duration, "duration", c.Duration, "minimum measured duration per cycle (up to 168h)")
	flag.DurationVar(&c.Pause, "pause", c.Pause, "pause between complete sweeps, zero to saturate")
	flag.DurationVar(&c.Sample, "sample", c.Sample, "minimum interval between heap samples (at least 1s)")
	flag.DurationVar(&c.Deadline, "deadline", c.Deadline, "timeout for each connection attempt and stream echo")
	flag.DurationVar(&c.Settle, "settle", c.Settle, "wait for cleanup after each cycle")
	flag.Int64Var(&c.ResidualMiB, "retained-mib", c.ResidualMiB, "max heap growth after closing, relative to process baseline")
	flag.Int64Var(&c.GrowthMiB, "growth-mib", c.GrowthMiB, "max live heap growth relative to post-warm-up")
	flag.BoolVar(&c.PreflightOnly, "preflight", false, "check limits and exit without opening sockets")
	failureHeap := flag.String("failure-heap", "", "write a heap profile after a failed run, without overwriting existing files")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, c, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		if *failureHeap != "" {
			if saveErr := writeFailureHeap(*failureHeap); saveErr != nil {
				fmt.Fprintln(os.Stderr, "failure profile:", saveErr)
			}
		}
		os.Exit(1)
	}
}

// Capture the post-cleanup heap only after recording the original failure.
// Avoid extra collections, profiler work or disk IO in timed sections.
func writeFailureHeap(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	return errors.Join(pprof.WriteHeapProfile(f), f.Close())
}

type report struct {
	Cycle             int
	Phase, EchoMode   string
	Connections       int64
	Verified          uint64
	Elapsed, P50, P99 time.Duration
	PerSecond         float64
	Usage             resources
	Delta             delta
	WorkerQueueDrops  *uint64 `json:",omitempty"`
}

func run(ctx context.Context, cfg settings, w io.Writer) (err error) {
	enc := json.NewEncoder(w)
	var cycle int
	defer func() {
		if err != nil {
			_ = enc.Encode(map[string]any{"Phase": "failure", "Cycle": cycle, "Error": err.Error()})
		}
	}()
	if err = cfg.validate(); err != nil {
		return err
	}
	before, err := snapshot()
	if err != nil {
		return err
	}
	b, check := preflight(before.FDs, cfg.Connections)
	env := map[string]any{"Phase": "preflight", "Settings": cfg, "Baseline": before, "Limits": b, "Go": runtime.Version(),
		"OS": runtime.GOOS, "Arch": runtime.GOARCH, "Procs": runtime.GOMAXPROCS(0), "Started": time.Now().UTC()}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" || s.Key == "vcs.modified" {
				env[s.Key] = s.Value
			}
		}
	}
	if err = enc.Encode(env); err != nil {
		return err
	}
	if check != nil || cfg.PreflightOnly {
		return check
	}
	for cycle = 1; cycle <= cfg.Cycles; cycle++ {
		err = exercise(ctx, cfg, cycle, before, enc)
		if err = errors.Join(err, recoverResources(cfg, cycle, before, enc)); err != nil {
			return err
		}
	}
	return enc.Encode(map[string]any{"Phase": "complete", "Cycles": cfg.Cycles})
}

func recoverResources(cfg settings, cycle int, before resources, enc *json.Encoder) error {
	started := time.Now()
	for {
		after, err := snapshot()
		if err != nil {
			return err
		}
		r := report{Cycle: cycle, Phase: "closed", EchoMode: cfg.EchoMode, Usage: after, Delta: change(after, before), Elapsed: time.Since(started)}
		if r.Elapsed <= cfg.Settle && r.Delta.recovered(cfg) {
			return enc.Encode(r)
		}
		if r.Elapsed >= cfg.Settle {
			if err = enc.Encode(r); err != nil {
				return err
			}
			if r.Delta.recovered(cfg) {
				return fmt.Errorf("resource recovery took %s, limit %s", r.Elapsed, cfg.Settle)
			}
			return fmt.Errorf("resource recovery outside limits: %+v", r.Delta)
		}
		time.Sleep(min(200*time.Millisecond, cfg.Settle-r.Elapsed))
	}
}

func exercise(parent context.Context, cfg settings, cycle int, before resources, enc *json.Encoder) (err error) {
	ctx, cancel := context.WithCancelCause(parent)
	defer cancel(nil)
	ep, err := start(cfg)
	if err != nil {
		return err
	}
	ep.serve(ctx, cancel, cfg)
	clients := make([]sender, cfg.Connections)
	latencies := make([]time.Duration, cfg.Connections)
	defer func() {
		cancel(nil)
		err = errors.Join(err, ep.close())
		for _, c := range clients {
			if c.close != nil {
				err = errors.Join(err, c.close())
			}
		}
		done := make(chan struct{})
		go func() { ep.handlers.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(cfg.Settle):
			err = errors.Join(err, errors.New("server workers still running"))
		}
	}()

	var sweep uint64
	// Each worker owns one slot at a time. A sweep completes only after
	// every slot has exchanged an echo on its original connection.
	oneSweep := func() error {
		var next atomic.Int64
		var wg sync.WaitGroup
		for range min(cfg.Workers, len(clients)) {
			wg.Go(func() {
				for ctx.Err() == nil {
					id := int(next.Add(1) - 1)
					if id >= len(clients) {
						return
					}
					started := time.Now()
					op, stop := context.WithTimeout(ctx, cfg.Deadline)
					var e error
					if sweep == 0 {
						clients[id], e = ep.connect(op)
						if e != nil {
							e = fmt.Errorf("connect: %w", e)
						}
					}
					if e == nil {
						e = exchange(op, clients[id], id, sweep)
					}
					stop()
					if e != nil {
						cancel(fmt.Errorf("sweep %d, slot %d: %w", sweep, id, e))
						return
					}
					latencies[id] = time.Since(started)
				}
			})
		}
		wg.Wait()
		if e := context.Cause(ctx); e != nil {
			return e
		}
		if n := ep.accepted.Load(); n != int64(cfg.Connections) {
			return fmt.Errorf("accepted %d, wanted %d", n, cfg.Connections)
		}
		sweep++
		return nil
	}

	base := before
	for _, phase := range []string{"setup", "warm", "measure"} {
		d := map[string]time.Duration{"setup": 0, "warm": cfg.Warm, "measure": cfg.Duration}[phase]
		r := report{Cycle: cycle, Phase: phase, EchoMode: cfg.EchoMode}
		var h histogram
		started := time.Now()
		nextReport := started.Add(cfg.Sample)
		for {
			if e := oneSweep(); e != nil {
				return fmt.Errorf("%s after %d verified: %w", phase, r.Verified, e)
			}
			r.Verified += uint64(len(clients))
			for _, latency := range latencies {
				h.add(latency)
			}
			now := time.Now()
			r.Elapsed = now.Sub(started)
			if (now.Round(0).Sub(started.Round(0)) - r.Elapsed).Abs() > time.Second {
				return errors.New("clock discontinuity or suspend")
			}
			last := r.Elapsed >= d
			if last || now.After(nextReport) {
				r.Connections = ep.accepted.Load()
				r.P50 = h.percentile(r.Verified, 50)
				r.P99 = h.percentile(r.Verified, 99)
				r.PerSecond = float64(r.Verified) / r.Elapsed.Seconds()
				r.Usage, err = snapshot()
				if err != nil {
					return err
				}
				r.Delta = change(r.Usage, base)
				if ep.drops != nil {
					drops := ep.drops()
					r.WorkerQueueDrops = &drops
				}
				if err = enc.Encode(r); err != nil {
					return err
				}
				if phase == "measure" && r.Delta.LiveHeap > cfg.GrowthMiB<<20 {
					return fmt.Errorf("live heap increased by %d bytes", r.Delta.LiveHeap)
				}
				if last {
					if phase == "warm" {
						base = r.Usage
					}
					break
				}
				nextReport = now.Add(cfg.Sample)
			}
			if cfg.Pause > 0 {
				select {
				case <-ctx.Done():
					return context.Cause(ctx)
				case <-time.After(min(cfg.Pause, d-r.Elapsed)):
				}
			}
		}
	}
	return context.Cause(ctx)
}
