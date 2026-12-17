package metrics_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/metrics"
)

func ExampleNewHandler() {
	// Use the application's existing server and client transport.
	srv := &http3.Server{}
	tr := &http3.Transport{}
	diagnostics := http.NewServeMux()
	diagnostics.Handle("/metrics", metrics.NewHandler(func(add func(lquic.ConnectionStats)) {
		if s, ok := tr.ConnectionStats("service.example:443"); ok {
			add(s)
		}
	}, srv))

	// Exercise the private mux without opening a listener.
	w := httptest.NewRecorder()
	diagnostics.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for line := range strings.SplitSeq(w.Body.String(), "\n") {
		if strings.HasPrefix(line, "lquic_quic_connections ") ||
			strings.HasPrefix(line, "lquic_http3_active_requests ") {
			fmt.Println(line)
		}
	}
	// Output:
	// lquic_quic_connections 0
	// lquic_http3_active_requests 0
}
