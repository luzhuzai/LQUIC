package lquic_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/metrics"
	"github.com/luzhuzai/LQUIC/qlog"
)

func TestEndpointQLog(t *testing.T) {
	var a, b bytes.Buffer
	c, _ := qlog.New(&a, 512)
	s, _ := qlog.New(&b, 512)
	t.Cleanup(func() { _ = c.Close(); _ = s.Close() })
	_, _, local, remote := newNativePair(t, &lquic.QUICConfig{QLog: c}, &lquic.QUICConfig{QLog: s})
	local.Close(nil)
	remote.Close(nil)
	for _, rec := range []*qlog.Recorder{c, s} {
		if err := rec.Close(); err != nil || rec.Dropped() > 0 {
			t.Fatalf("err %v dropped %d", err, rec.Dropped())
		}
	}
	for role, buf := range map[string]*bytes.Buffer{"client": &a, "server": &b} {
		for i, line := range bytes.Split(bytes.TrimSuffix(buf.Bytes(), []byte{'\n'}), []byte{'\n'}) {
			var doc map[string]any
			if len(line) < 2 || line[0] != 0x1e || json.Unmarshal(line[1:], &doc) != nil {
				t.Fatalf("malformed record %q", line)
			}
			if i == 0 {
				if doc["qlog_format"] != "JSON-SEQ" || !bytes.Contains(line, []byte(role)) {
					t.Fatalf("invalid qlog header %q", line)
				}
			} else if doc["group_id"] != "1" || doc["data"] == nil || doc["time"] == nil {
				t.Fatalf("bad event %q", line)
			}
		}
		for _, event := range []string{"transport:packet_sent", "transport:packet_received", "handshake_started", "handshake_completed", "closed"} {
			if !strings.Contains(buf.String(), event) {
				t.Fatalf("%s missing %q", role, event)
			}
		}
		for _, secret := range []string{"127.0.0.1", "localhost", "payload", "server_name", "dest_cid", "secret"} {
			if strings.Contains(buf.String(), secret) {
				t.Errorf("unexpected %q", secret)
			}
		}
	}
}

func TestSetupLogOmitsRemoteAddress(t *testing.T) {
	var out bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&out, &slog.HandlerOptions{Level: slog.LevelDebug}))
	cl, err := client.New(client.Config{RemoteAddr: "private.invalid", TLSConfig: &tls.Config{}, QUICConfig: &lquic.QUICConfig{Logger: logger}})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if cl.Connect() == nil || !strings.Contains(out.String(), `"stage":"resolve"`) || strings.Contains(out.String(), "private") {
		t.Fatalf("unexpected log %s", out.String())
	}
}

func TestEndpointPerformanceMetrics(t *testing.T) {
	const payload = "private payload"
	ctx, _, local, remote := newNativePair(t,
		&lquic.QUICConfig{EnablePerformanceStats: true},
		&lquic.QUICConfig{InitialMaxStreamDataUni: uint64(len(payload))},
	)
	st, err := local.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Exhaust the stream credit with a single partial write.
	if n, err := local.SendStream(st.ID(), []byte(payload+"!"), false); err != nil || n != len(payload) {
		t.Fatalf("SendStream = %d, %v", n, err)
	}
	h := metrics.NewHandler(func(add func(lquic.ConnectionStats)) {
		add(local.Stats())
		add(remote.Stats())
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := w.Body.String()
	for _, line := range []string{"lquic_quic_connections 2", "lquic_quic_performance_connections 1", "lquic_quic_flow_control_blocked_events 1"} {
		if !strings.Contains(body, "\n"+line+"\n") {
			t.Errorf("missing %q in %s", line, body)
		}
	}
	for _, secret := range []string{"127.0.0.1", "localhost", payload} {
		if strings.Contains(body, secret) {
			t.Errorf("metrics exposed %q", secret)
		}
	}
}
