package metrics

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/internal/transport"
	"github.com/luzhuzai/LQUIC/server"
)

func scrape(h http.Handler, method string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://private.example/secret?token=invisible", nil)
	r.Header.Set("Authorization", "Bearer private-key")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Check each HELP/TYPE/sample triple and reject labels or duplicate names.
func readSample(t *testing.T, body string) map[string]string {
	t.Helper()
	if !strings.HasSuffix(body, "\n") || strings.ContainsAny(body, "{}") {
		t.Fatalf("invalid exposition %q", body)
	}
	lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
	if len(lines)%3 != 0 {
		t.Fatalf("incomplete metric %q", body)
	}
	got := make(map[string]string)
	for i := 0; i < len(lines); i += 3 {
		fields := strings.Fields(lines[i+2])
		if len(fields) != 2 || !strings.HasPrefix(fields[0], "lquic_") {
			t.Fatalf("invalid sample %q", lines[i+2])
		}
		name := fields[0]
		kind := "gauge"
		if strings.HasSuffix(name, "_total") {
			kind = "counter"
		}
		if !strings.HasPrefix(lines[i], "# HELP "+name+" ") || lines[i+1] != "# TYPE "+name+" "+kind {
			t.Fatalf("invalid metadata %q", lines[i:i+3])
		}
		if _, duplicate := got[name]; duplicate {
			t.Fatalf("duplicate metric %s", name)
		}
		got[name] = fields[1]
	}
	return got
}

func TestScrape(t *testing.T) {
	var server http3.Server
	h := NewHandler(func(add func(lquic.ConnectionStats)) {
		add(lquic.ConnectionStats{
			PacketsSent: 3, PacketsReceived: 1, BytesSent: 300, BytesReceived: 20,
			LostPackets: 1, PTOProbes: 2, KeepAliveProbes: 7, DatagramsDropped: 1, AuthenticationFailures: 3,
			BytesInFlight: 55, CongestionWindow: 1234,
			LatestRTT: time.Millisecond, SmoothedRTT: 10 * time.Millisecond,
		})
		add(lquic.ConnectionStats{
			PacketsSent: 2, PacketsReceived: 3, BytesSent: 100, BytesReceived: 80,
			LostPackets: 2, PTOProbes: 3, KeepAliveProbes: 1, DatagramsDropped: 3, AuthenticationFailures: 4,
			BytesInFlight: 20, CongestionWindow: 2345,
			LatestRTT: time.Millisecond, SmoothedRTT: 30 * time.Millisecond,
		})
		add(lquic.ConnectionStats{SmoothedRTT: 333 * time.Millisecond})
	}, &server)
	w := scrape(h, http.MethodGet)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/plain; version=0.0.4; charset=utf-8" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response %d %v", w.Code, w.Header())
	}
	body := w.Body.String()
	for _, secret := range []string{"private", "secret", "invisible", "192.0.2.1"} {
		if strings.Contains(body, secret) {
			t.Fatalf("exposed %q", secret)
		}
	}
	want := map[string]string{
		"lquic_quic_connections": "3", "lquic_quic_sent_packets": "5", "lquic_quic_received_packets": "4",
		"lquic_quic_sent_bytes": "400", "lquic_quic_received_bytes": "100", "lquic_quic_lost_packets": "3",
		"lquic_quic_keep_alive_probes": "8", "lquic_quic_datagrams_dropped": "4",
		"lquic_quic_pto_probes": "5", "lquic_quic_authentication_failures": "7",
		"lquic_quic_in_flight_bytes": "75", "lquic_quic_congestion_window_bytes": "3579",
		"lquic_quic_performance_connections": "0",
		"lquic_quic_rtt_connections":         "2", "lquic_quic_mean_smoothed_rtt_seconds": "0.02",
		"lquic_http3_connections": "0", "lquic_http3_active_requests": "0",
		"lquic_http3_admitted_requests_total": "0", "lquic_http3_rejected_requests_total": "0",
	}
	if got := readSample(t, body); !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPerformanceSample(t *testing.T) {
	sources := []*transport.PerformanceStats{
		{StreamBytes: 9000, RetransmitQueuedBytes: 1200, QueueHigh: 31, QueueFull: 2, FlowBlocked: 3, CongestionBlocked: 4, PacingBlocked: 5, AmplificationBlocked: 6},
		nil,
		{StreamBytes: 3000, RetransmitQueuedBytes: 75, QueueHigh: 7, QueueFull: 11, FlowBlocked: 13, CongestionBlocked: 17, PacingBlocked: 19, AmplificationBlocked: 23},
		{},
	}
	h := NewHandler(func(add func(lquic.ConnectionStats)) {
		for _, p := range sources {
			add(lquic.ConnectionStats{Performance: p})
		}
	})
	want := map[string]string{
		"lquic_quic_stream_sent_bytes":              "12000",
		"lquic_quic_stream_retransmit_queued_bytes": "1275",
		"lquic_quic_peak_pending_frames":            "31",
		"lquic_quic_send_queue_full_events":         "13",
		"lquic_quic_flow_control_blocked_events":    "16",
		"lquic_quic_congestion_blocked_events":      "21",
		"lquic_quic_pacing_blocked_events":          "24",
		"lquic_quic_amplification_blocked_events":   "29",
	}
	got := readSample(t, scrape(h, http.MethodGet).Body.String())
	if got["lquic_quic_connections"] != "4" || got["lquic_quic_performance_connections"] != "3" {
		t.Fatalf("unexpected coverage %v", got)
	}
	for name, value := range want {
		if got[name] != value {
			t.Errorf("%s = %q, want %s", name, got[name], value)
		}
	}

	// A measured zero and a disabled sample convey different information.
	sources = sources[3:]
	got = readSample(t, scrape(h, http.MethodGet).Body.String())
	for name := range want {
		if got[name] != "0" {
			t.Errorf("%s = %q, want 0", name, got[name])
		}
	}
	sources[0] = nil
	got = readSample(t, scrape(h, http.MethodGet).Body.String())
	if got["lquic_quic_performance_connections"] != "0" {
		t.Fatalf("unexpected coverage %v", got)
	}
	for name := range want {
		if _, ok := got[name]; ok {
			t.Errorf("%s present without any measurements", name)
		}
	}
}

func TestServerCounters(t *testing.T) {
	var s httpSample
	s.add(http3.ServerStats{Connections: 1, ActiveRequests: 2, AdmittedRequests: 9, RejectedRequests: 8})
	s.add(http3.ServerStats{Connections: 4, ActiveRequests: 3, AdmittedRequests: 2, RejectedRequests: 1})
	var b strings.Builder
	s.write(&b)
	want := map[string]string{
		"lquic_http3_connections": "5", "lquic_http3_active_requests": "5",
		"lquic_http3_admitted_requests_total": "11", "lquic_http3_rejected_requests_total": "9",
	}
	if got := readSample(t, b.String()); !maps.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestFreshSample(t *testing.T) {
	live := true
	h := NewHandler(func(add func(lquic.ConnectionStats)) {
		if live {
			add(lquic.ConnectionStats{BytesSent: 8})
		}
	})
	for _, n := range []string{"8", "0"} {
		got := readSample(t, scrape(h, http.MethodGet).Body.String())
		if got["lquic_quic_sent_bytes"] != n || got["lquic_quic_mean_smoothed_rtt_seconds"] != "" || got["lquic_http3_connections"] != "" {
			t.Fatalf("unexpected sample %v", got)
		}
		live = false
	}
}

func TestMethods(t *testing.T) {
	h := NewHandler(func(func(lquic.ConnectionStats)) { t.Fatal("unexpected collection") })
	if w := scrape(h, http.MethodPost); w.Code != 405 || w.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST %d %v", w.Code, w.Header())
	}
	if w := scrape(h, http.MethodHead); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("HEAD %d %q", w.Code, w.Body)
	}
}

func TestParallelScrapes(t *testing.T) {
	h := NewHandlerWithNativeServers(func(add func(lquic.ConnectionStats)) {
		add(lquic.ConnectionStats{PTOProbes: 3, Performance: &transport.PerformanceStats{FlowBlocked: 2}})
	}, []*server.Server{{}}, &http3.Server{})
	want := scrape(h, http.MethodGet).Body.String()
	var group sync.WaitGroup
	for i := range 8 {
		group.Go(func() {
			if got := scrape(h, http.MethodGet).Body.String(); got != want {
				t.Errorf("scrape %d differed from baseline", i)
			}
		})
	}
	group.Wait()
}

func TestServerOnly(t *testing.T) {
	server := &http3.Server{}
	sources := []*http3.Server{server, nil, server}
	h := NewHandler(nil, sources...)
	clear(sources)
	got := readSample(t, scrape(h, http.MethodGet).Body.String())
	if got["lquic_http3_connections"] != "0" || got["lquic_quic_connections"] != "" {
		t.Fatalf("unexpected sample %v", got)
	}
}
