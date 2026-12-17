package main

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	l "github.com/luzhuzai/LQUIC"
)

// Both peers are pinned to the same single version. Any fallback or
// missing authenticated response must fail the test, including warm-up.
func TestCrossHTTP3(t *testing.T) {
	for _, k := range []string{"BENCH_ROLE", "SPLIT", "PROFILE", "HISTOGRAM", "SAMPLES", "WARM", "WARM_SECONDS", "SECONDS_RUN", "RATE", "CONNECTIONS", "IDLE", "SLOW", "SLOW_MS", "STATIC", "MATCH", "STREAMS"} {
		t.Setenv(k, "")
	}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	cert := ts.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	ts.Close()
	for _, v := range []uint32{l.QUICVersion1, l.QUICVersion2} {
		for _, pair := range []string{"LQ", "QL"} {
			for _, trailers := range []bool{false, true} {
				t.Run(fmt.Sprintf("%08x/%s/trailers=%t", v, pair, trailers), func(t *testing.T) {
					if err := trial(pair[:1], pair[1:], v, 16, 4, 16384, trailers, cert, roots); err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}
}
