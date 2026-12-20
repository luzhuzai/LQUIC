package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fixtures(t *testing.T) (string, []module) {
	t.Helper()
	dir := t.TempDir()
	for i := 1; i <= 2; i++ {
		prefix := filepath.Join(dir, "example.com", "sample", "@v", fmt.Sprintf("v1.0.%d", i))
		if err := os.MkdirAll(filepath.Dir(prefix), 0700); err != nil {
			t.Fatal(err)
		}
		for ext, data := range map[string]string{
			".info": fmt.Sprintf(`{"Version":"v1.0.%d"}`, i),
			".mod":  "module example.com/sample",
			".zip":  strings.Repeat("payload", i*8000),
		} {
			if err := os.WriteFile(prefix+ext, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	modules, err := manifest(dir)
	if err != nil || len(modules) != 2 {
		t.Fatal(err, len(modules))
	}
	return dir, modules
}

func TestReadOnlyModuleManifest(t *testing.T) {
	cache, modules := fixtures(t)
	h := proxy(cache, modules)
	route := modules[0][0].path
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", route, "", 200},
		{"GET", route, "body", 400},
		{"GET", "/example.com/sample/@latest", "", 404},
		{"GET", "/example.com/sample/@v/v1.2.3.info", "", 404},
		{"GET", "/sumdb/sum.golang.org/supported", "", 404},
		{"GET", route + "?foo=bar", "", 404},
		{"POST", route, "", 404},
	} {
		req := httptest.NewRequest(tc.method, "https://example.com"+tc.path, strings.NewReader(tc.body))
		req.ProtoMajor = 3
		req.TLS.NegotiatedProtocol = "h3"
		req.ContentLength = -1
		req.Header.Set("Disable-Module-Fetch", "false")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.status {
			t.Fatalf("%s %s: got %d", tc.method, tc.path, rec.Code)
		}
	}
	file := filepath.Join(cache, route)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := manifest(cache); err == nil {
		t.Fatal("accepted missing file")
	}
	if err := os.Symlink(file+".missing", file); err == nil {
		if _, err := manifest(cache); err == nil {
			t.Fatal("accepted symlink")
		}
	}
}

func TestSchedule(t *testing.T) {
	for _, tc := range []string{"", "3", "0:50", "1:101", "1:-1", "1:0,", "one:0", "999999999999:0"} {
		s := schedule{rate: 10, start: 1, workers: 2, candidate: "127.0.0.1:8000"}
		if s.parse(tc) == nil {
			t.Fatalf("accepted %q", tc)
		}
	}
	s := schedule{rate: 10, start: 1, workers: 2}
	if s.parse("3:1") == nil {
		t.Fatal("missing candidate")
	}
	s.candidate = "127.0.0.1:8000"
	if err := s.parse("10:10,60:50,60:0"); err != nil || len(s.phases) != 3 {
		t.Fatal(err)
	}
	for _, percent := range []int{0, 1, 5, 10, 50, 100} {
		var counts [2][2]int
		for i := range 200 {
			side, mod := route(i, percent, 2)
			counts[side][mod]++
		}
		if counts != [2][2]int{{100 - percent, 100 - percent}, {percent, percent}} {
			t.Fatal(percent, counts)
		}
	}
	o := observations{latencies: []int64{6, 9, 1, 3, 8, 2}}
	if got := o.summary(7); got.P50 != 3 || got.P99 != 9 || got.Errors != 1 {
		t.Fatal(got)
	}
}

func launch(t *testing.T, cache string, modules []module, stack string, cert tls.Certificate) (string, func() int) {
	return launchApp(t, cache, modules, stack, cert, proxyApp)
}
func launchApp(t *testing.T, cache string, modules []module, stack string, cert tls.Certificate, application string) (string, func() int) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	pr, pw := io.Pipe()
	t.Cleanup(func() { cancel(); pr.Close() })
	go func() {
		err := serve(ctx, json.NewEncoder(pw), stack, "127.0.0.1:0", cache, modules, cert, application)
		pw.CloseWithError(err)
	}()
	reader := json.NewDecoder(pr)
	var ready struct {
		Addr, Stack string
		Ready       bool
	}
	if err := reader.Decode(&ready); err != nil || !ready.Ready || ready.Stack != stack || !validAddr(ready.Addr) {
		t.Fatal(ready, err)
	}
	return ready.Addr, func() int {
		cancel()
		var result struct {
			Requests        int
			Seconds         map[int64]int
			Stack, Protocol string
		}
		if err := reader.Decode(&result); err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, v := range result.Seconds {
			n += v
		}
		if result.Requests != n || result.Stack != stack || result.Protocol != "h3" {
			t.Fatal(result)
		}
		return n
	}
}

func TestHTTP3Canary(t *testing.T) {
	cache, modules := fixtures(t)
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	cert := ts.TLS.Certificates[0]
	ts.Close()
	a, stopA := launch(t, cache, modules, "L", cert)
	b, stopB := launch(t, cache, modules, "Q", cert)
	cfg := schedule{addr: a, candidate: b, rate: 8, workers: 2}
	var expected int64
	for _, m := range modules {
		for _, v := range m {
			expected += v.bytes
		}
	}
	for _, side := range []string{"L", "Q"} {
		tr := transport(side, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h3"}})
		client := &http.Client{Transport: tr, Timeout: requestTimeout}
		got, err := cfg.measure(client, modules, phase{seconds: 1, percent: 50}, time.Now(), nil)
		if err != nil || got.Total.Completed != 8 || got.Control.VerifiedBytes != 2*expected || got.Candidate.VerifiedBytes != 2*expected || got.Total.VerifiedBytes != 4*expected {
			t.Fatal(got, err)
		}
		// A 200 response with altered bytes is not a verified job.
		d := downloader{client, sha256.New(), make([]byte, 32<<10)}
		bad := modules[0][2]
		bad.digest[0] ^= 0xff
		if err := d.get("https://"+a, bad); err == nil || !strings.Contains(err.Error(), "mismatch") {
			t.Fatal(err)
		}
		if err := tr.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if n := stopA(); n != 26 {
		t.Fatal(n)
	}
	if n := stopB(); n != 24 {
		t.Fatal(n)
	}
}

func TestRejectLateStartAndProtocolFallback(t *testing.T) {
	cache, modules := fixtures(t)
	s := schedule{start: time.Now().Unix() - 1}
	if err := s.replay(json.NewEncoder(io.Discard), "L", nil, modules); err == nil {
		t.Fatal("past start accepted")
	}
	req := httptest.NewRequest("GET", "https://example.net"+modules[0][0].path, nil)
	rec := httptest.NewRecorder()
	proxy(cache, modules).ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
}

func TestSampleOrderAndExclusiveCreation(t *testing.T) {
	dir, modules := fixtures(t)
	cfg := schedule{start: 100, rate: 2, phases: []phase{{1, 50}, {1, 0}}}
	var out strings.Builder
	if err := cfg.writeSamples(&out, modules, [][]int64{{50, -100}, {70, 0}}); err != nil {
		t.Fatal(err)
	}
	if got, want := out.String(), `phase,start,index,target,module,scheduled_ns,elapsed_us,status
0,100,0,candidate,/example.com/sample/@v/v1.0.1,250000000,50,ok
0,100,1,control,/example.com/sample/@v/v1.0.1,750000000,100,error
1,101,0,control,/example.com/sample/@v/v1.0.1,250000000,70,ok
1,101,1,control,/example.com/sample/@v/v1.0.2,750000000,0,unsent
`; got != want {
		t.Fatalf("CSV got %q", got)
	}
	cfg.samples = filepath.Join(dir, "records.csv")
	if err := os.WriteFile(cfg.samples, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.start = time.Now().Unix() + 10
	if err := cfg.replay(json.NewEncoder(io.Discard), "L", nil, modules); !os.IsExist(err) {
		t.Fatal(err)
	}
}
