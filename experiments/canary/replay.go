package main

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type phase struct{ seconds, percent int }

type schedule struct {
	addr, candidate, samples string
	application              string
	pull                     pullFunc
	saturated                bool
	start                    int64
	rate, workers            int
	phases                   []phase
}

func (s *schedule) parse(spec string) error {
	if s.rate <= 0 || s.workers <= 0 || s.workers > 1024 || s.start <= 0 {
		return errors.New("expected positive --rate, --start and 1 to 1024 workers")
	}
	if s.candidate != "" && (!validAddr(s.candidate) || s.addr == s.candidate) {
		return errors.New("expected distinct control and candidate addresses")
	}
	jobs := 0
	for part := range strings.SplitSeq(spec, ",") {
		d, p, ok := strings.Cut(part, ":")
		seconds, e := strconv.Atoi(d)
		percent, f := strconv.Atoi(p)
		if !ok || e != nil || f != nil || percent < 0 || percent > 100 || seconds <= 0 || s.rate > 10_000_000/seconds {
			return errors.New("expected seconds:percent, at most 10 million jobs per phase")
		}
		if percent > 0 && s.candidate == "" {
			return errors.New("missing --candidate")
		}
		jobs += seconds * s.rate
		if s.samples != "" && jobs > 10_000_000 {
			return errors.New("at most 10 million CSV samples per run")
		}
		s.phases = append(s.phases, phase{seconds, percent})
	}
	return nil
}

// Spread candidate jobs across the entire phase. Rotate the module selection
// independently within each cohort so a 50% split never pins all large jobs to one side.
func route(i, percent, modules int) (side, index int) {
	before := (i*percent + 50) / 100
	if ((i+1)*percent+50)/100 > before {
		return 1, before % modules
	}
	return 0, (i - before) % modules
}

type downloader struct {
	client *http.Client
	hash   hash.Hash
	buf    []byte
}

func (d *downloader) get(origin string, a artifact) error {
	resp, err := d.client.Get(origin + a.path)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ProtoMajor != 3 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h3" || resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected %s HTTP status %d for %s", resp.Proto, resp.StatusCode, a.path)
	}
	d.hash.Reset()
	n, err := io.CopyBuffer(d.hash, io.LimitReader(resp.Body, a.bytes+1), d.buf)
	if err != nil {
		return err
	}
	var sum [sha256.Size]byte
	d.hash.Sum(sum[:0])
	if n != a.bytes || sum != a.digest {
		return fmt.Errorf("content mismatch for %s", a.path)
	}
	return nil
}

type sample struct {
	Requests      int   `json:"requests"`
	Completed     int   `json:"completed"`
	Errors        int   `json:"errors"`
	VerifiedBytes int64 `json:"verified_bytes"`
	P50           int64 `json:"p50_us"`
	P99           int64 `json:"p99_us"`
	Late          int   `json:"late"`
}

type phaseResult struct {
	Application string `json:"application"`
	Stack       string `json:"stack"`
	Protocol    string `json:"protocol"`
	Start       int64  `json:"start"`
	End         int64  `json:"end"`
	Percent     int    `json:"percent"`
	Control     sample `json:"control"`
	Candidate   sample `json:"candidate"`
	Total       sample `json:"total"`
}

type observations struct {
	latencies []int64
	bytes     int64
	late      int
}

func (o observations) summary(n int) sample {
	k := len(o.latencies)
	s := sample{Requests: n, Completed: k, Errors: n - k, VerifiedBytes: o.bytes, Late: o.late}
	if k > 0 {
		slices.Sort(o.latencies)
		s.P50 = o.latencies[(k*50-1)/100]
		s.P99 = o.latencies[(k*99-1)/100]
	}
	return s
}

// Center each arrival in its own slot. With synchronized machines this
// keeps boundary traffic out of the adjacent server counter window. Record
// the same deadline in the CSV and time every job from that deadline.
func (s schedule) offset(i int) time.Duration {
	return (2*time.Duration(i) + 1) * time.Second / (2 * time.Duration(s.rate))
}

func (s schedule) measure(client *http.Client, modules []module, p phase, start time.Time, samples []int64) (phaseResult, error) {
	end := start.Add(time.Duration(p.seconds) * time.Second)
	total := s.rate * p.seconds
	candidates := (total*p.percent + 50) / 100
	origins := [2]string{"https://" + s.addr, "https://" + s.candidate}
	var mu sync.Mutex
	var firstErr error
	var observationsBySide [2]observations
	observationsBySide[0].latencies = make([]int64, 0, total-candidates)
	observationsBySide[1].latencies = make([]int64, 0, candidates)
	var next atomic.Int64
	var wg sync.WaitGroup
	for range min(s.workers, total) {
		wg.Go(func() {
			d := newDownloader(client)
			for {
				i := int(next.Add(1) - 1)
				if i >= total {
					return
				}
				at := start.Add(s.offset(i))
				side, index := route(i, p.percent, len(modules))
				time.Sleep(time.Until(at))
				if !time.Now().Before(end) {
					return
				}
				bytes, err := s.fetch(d, origins[side], modules, index)
				finish := time.Now()
				elapsed := max(1, finish.Sub(at).Microseconds())
				if samples != nil {
					// Each worker owns this index. Negative means failed, zero unsent.
					samples[i] = elapsed
					if err != nil {
						samples[i] = -elapsed
					}
				}
				mu.Lock()
				o := &observationsBySide[side]
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
				} else {
					o.latencies = append(o.latencies, elapsed)
					o.bytes += bytes
				}
				if !finish.Before(end) {
					o.late++
				}
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	time.Sleep(time.Until(end))
	a, b := observationsBySide[0], observationsBySide[1]
	result := phaseResult{Protocol: "h3", Start: start.Unix(), End: end.Unix(), Percent: p.percent,
		Control: a.summary(total - candidates), Candidate: b.summary(candidates)}
	if candidates == 0 {
		result.Total = result.Control
	} else if candidates == total {
		result.Total = result.Candidate
	} else {
		result.Total = observations{append(a.latencies, b.latencies...), a.bytes + b.bytes, a.late + b.late}.summary(total)
	}
	if result.Total.Errors > 0 && firstErr == nil {
		firstErr = errors.New("scheduled workload exceeded the observation window")
	}
	return result, firstErr
}

func (s schedule) replay(out *json.Encoder, stack string, tr roundTripper, modules []module) (err error) {
	client := &http.Client{Transport: tr, Timeout: requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	now := time.Now()
	// Retain a monotonic reference for every scheduled arrival and deadline.
	start := now.Add(time.Unix(s.start, 0).Sub(now))
	if !start.After(now) || start.Unix() != s.start {
		return errors.New("--start must be a future Unix second")
	}
	if s.application == "" {
		s.application = proxyApp
	}
	if s.saturated {
		return s.capacity(out, client, stack, modules, start)
	}
	var samples [][]int64
	if s.samples != "" {
		file, openErr := os.OpenFile(s.samples, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if openErr != nil {
			return openErr
		}
		defer func() {
			err = errors.Join(err, s.writeSamples(file, modules, samples), file.Close())
		}()
	}
	for _, p := range s.phases {
		var times []int64
		if s.samples != "" {
			times = make([]int64, s.rate*p.seconds)
			samples = append(samples, times)
		}
		result, err := s.measure(client, modules, p, start, times)
		result.Stack = stack
		result.Application = s.application
		if e := out.Encode(result); e != nil {
			return e
		}
		if err != nil {
			return err
		}
		start = start.Add(time.Duration(p.seconds) * time.Second)
	}
	// The external sampler includes a counter reading at the end boundary.
	time.Sleep(time.Until(start.Add(2 * time.Second)))
	return nil
}

// writeSamples runs outside the measurement window. The input slices are
// indexed by planned arrival, independent of how workers completed the jobs.
func (s schedule) writeSamples(dst io.Writer, modules []module, samples [][]int64) error {
	w := csv.NewWriter(dst)
	if err := w.Write([]string{"phase", "start", "index", "target", "module", "scheduled_ns", "elapsed_us", "status"}); err != nil {
		return err
	}
	start := s.start
	targets := [2]string{"control", "candidate"}
	for phase, values := range samples {
		p := s.phases[phase]
		for i, elapsed := range values {
			side, index := route(i, p.percent, len(modules))
			status := "ok"
			if elapsed == 0 {
				status = "unsent"
			} else if elapsed < 0 {
				status = "error"
				elapsed = -elapsed
			}
			scheduled := s.offset(i)
			file := strings.TrimSuffix(modules[index][0].path, ".info")
			if err := w.Write([]string{strconv.Itoa(phase), strconv.FormatInt(start, 10),
				strconv.Itoa(i), targets[side], file, strconv.FormatInt(int64(scheduled), 10),
				strconv.FormatInt(elapsed, 10), status}); err != nil {
				return err
			}
		}
		start += int64(p.seconds)
	}
	w.Flush()
	return w.Error()
}
