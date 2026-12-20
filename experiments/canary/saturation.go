package main

import (
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	proxyApp = "goproxy"
	imageApp = "go-containerregistry"
)

// A pull checks one complete artifact on one of the two applications.
type pullFunc func(*http.Client, string, int) (int64, error)

func newDownloader(client *http.Client) *downloader {
	return &downloader{client: client, hash: sha256.New(), buf: make([]byte, 32<<10)}
}

func (s schedule) fetch(d *downloader, origin string, modules []module, index int) (int64, error) {
	if s.pull != nil {
		return s.pull(d.client, origin, index)
	}
	if s.application == imageApp {
		return 0, errors.New("registry workload was not initialized")
	}
	var n int64
	for _, a := range modules[index] {
		if err := d.get(origin, a); err != nil {
			return 0, err
		}
		n += a.bytes
	}
	return n, nil
}

type capacityRun struct {
	Application   string `json:"application"`
	Stack         string `json:"stack"`
	Protocol      string `json:"protocol"`
	Start         int64  `json:"start"`
	WarmEnd       int64  `json:"warm_end"`
	End           int64  `json:"end"`
	Workers       int    `json:"workers"`
	Requests      int    `json:"requests"`
	Completed     int    `json:"completed"`
	Errors        int    `json:"errors"`
	VerifiedBytes int64  `json:"verified_bytes"`
	Warmup        int    `json:"warmup"`
	Drained       int    `json:"drained"`
}

type cycle struct {
	start, finish, bytes int64
	err                  error
}

// Each worker repeats the entire manifest, with the small and large item
// represented exactly once. Keep all attempts for receipt reconciliation.
// Count only cycles completely within the interval as measured goodput.
func (s schedule) cycles(client *http.Client, modules []module, start, end time.Time) [][]cycle {
	byWorker := make([][]cycle, s.workers)
	origin := "https://" + s.addr
	var wg sync.WaitGroup
	for worker := range s.workers {
		wg.Go(func() {
			d := newDownloader(client)
			time.Sleep(time.Until(start))
			for {
				begin := time.Now()
				if !begin.Before(end) {
					return
				}
				c := cycle{start: begin.Sub(start).Nanoseconds()}
				for j := range modules {
					n, err := s.fetch(d, origin, modules, j)
					if err != nil {
						c.err = err
						break
					}
					c.bytes += n
				}
				c.finish = time.Since(start).Nanoseconds()
				byWorker[worker] = append(byWorker[worker], c)
				if c.err != nil {
					return
				}
			}
		})
	}
	wg.Wait()
	return byWorker
}

func (r *capacityRun) summarize(dst io.Writer, results [][]cycle) error {
	w := csv.NewWriter(dst)
	if err := w.Write([]string{"index", "worker", "started_ns", "finished_ns", "verified_bytes", "status"}); err != nil {
		return err
	}
	warm, stop := (r.WarmEnd-r.Start)*1e9, (r.End-r.Start)*1e9
	var first error
	for worker, runs := range results {
		for _, c := range runs {
			state := "ok"
			switch {
			case c.err != nil:
				state = "error"
				r.Errors++
				if first == nil {
					first = c.err
				}
			case c.start < warm:
				r.Warmup++
			case c.finish >= stop:
				r.Drained++
			default:
				r.Completed++
				r.VerifiedBytes += c.bytes
			}
			if err := w.Write([]string{strconv.Itoa(r.Requests), strconv.Itoa(worker), strconv.FormatInt(c.start, 10), strconv.FormatInt(c.finish, 10), strconv.FormatInt(c.bytes, 10), state}); err != nil {
				return err
			}
			r.Requests++
		}
	}
	w.Flush()
	return errors.Join(first, w.Error())
}

func (s schedule) capacity(out *json.Encoder, client *http.Client, stack string, modules []module, start time.Time) error {
	if len(s.phases) != 2 || s.candidate != "" || s.phases[0].percent != 0 || s.phases[1].percent != 0 || s.samples == "" || len(modules) != 2 {
		return errors.New("capacity requires a warm-up, a measurement, one endpoint, two fixtures and a CSV")
	}
	file, err := os.OpenFile(s.samples, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	warm := start.Add(time.Duration(s.phases[0].seconds) * time.Second)
	end := warm.Add(time.Duration(s.phases[1].seconds) * time.Second)
	result := capacityRun{Application: s.application, Stack: stack, Protocol: "h3", Start: start.Unix(), WarmEnd: warm.Unix(), End: end.Unix(), Workers: s.workers}
	values := s.cycles(client, modules, start, end)
	// Keep the transport alive through listener drain, after measurement.
	time.Sleep(time.Until(end.Add(8 * time.Second)))
	err = errors.Join(result.summarize(file, values), file.Close())
	if result.Completed == 0 || result.VerifiedBytes == 0 {
		err = errors.Join(err, errors.New("no verified work within the measurement window"))
	}
	return errors.Join(err, out.Encode(result))
}
