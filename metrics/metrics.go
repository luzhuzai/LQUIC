// Package metrics exposes opt-in, label-free Prometheus text metrics for LQUIC.
// It opens no listener and registers no global handlers. Mount the handler on
// a private or authenticated diagnostics endpoint.
package metrics

import (
	"fmt"
	"io"
	"net/http"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
)

// NewHandler serves Prometheus text format 0.0.4. For each GET, collect calls
// add once per sampled connection, synchronously and serially. Do not retain
// add. Concurrent scrapes may invoke collect concurrently. A nil collect
// disables QUIC metrics. The handler retains only the callback and the fixed
// set of non-nil HTTP/3 servers used for admission counters.
//
// QUIC metrics are gauges over the current sample. Even sums of lifetime
// counts can decrease when connections leave. HTTP/3 connections are counted
// independently by the supplied servers.
func NewHandler(collect func(add func(lquic.ConnectionStats)), servers ...*http3.Server) http.Handler {
	sources := make(map[*http3.Server]struct{}, len(servers))
	for _, server := range servers {
		if server != nil {
			sources[server] = struct{}{}
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodHead {
			return
		}
		if collect != nil {
			var q quicSample
			collect(q.add)
			q.write(w)
		}
		if len(sources) > 0 {
			var h httpSample
			for server := range sources {
				h.add(server.Stats())
			}
			h.write(w)
		}
	})
}

type quicSample struct {
	keepAlive, datagramDrops                                            uint64
	connections, packetsSent, packetsReceived, bytesSent, bytesReceived uint64
	lost, pto, authFailures, inFlight, window, measured                 uint64
	rttSeconds                                                          float64
}

func (q *quicSample) add(s lquic.ConnectionStats) {
	q.connections++
	q.packetsSent += s.PacketsSent
	q.packetsReceived += s.PacketsReceived
	q.bytesSent += s.BytesSent
	q.bytesReceived += s.BytesReceived
	q.lost += s.LostPackets
	q.pto += s.PTOProbes
	q.keepAlive += s.KeepAliveProbes
	q.datagramDrops += s.DatagramsDropped
	q.authFailures += s.AuthenticationFailures
	q.inFlight += uint64(s.BytesInFlight)
	q.window += uint64(s.CongestionWindow)
	// SmoothedRTT starts with a prior estimate before any RTT sample.
	if s.LatestRTT > 0 && s.SmoothedRTT > 0 {
		q.measured++
		q.rttSeconds += s.SmoothedRTT.Seconds()
	}
}

func (q *quicSample) write(w io.Writer) {
	metric(w, "quic_connections", "gauge", "Connections sampled in this scrape.", q.connections)
	metric(w, "quic_sent_packets", "gauge", "Packets sent by sampled connections.", q.packetsSent)
	metric(w, "quic_received_packets", "gauge", "Packets received by sampled connections.", q.packetsReceived)
	metric(w, "quic_sent_bytes", "gauge", "Protected bytes sent by sampled connections.", q.bytesSent)
	metric(w, "quic_received_bytes", "gauge", "Bytes received by sampled connections.", q.bytesReceived)
	metric(w, "quic_lost_packets", "gauge", "Packets declared lost by sampled connections.", q.lost)
	metric(w, "quic_keep_alive_probes", "gauge", "Keep-alive probes queued by sampled connections.", q.keepAlive)
	metric(w, "quic_datagrams_dropped", "gauge", "Inbound DATAGRAMs discarded by full application queues on sampled connections.", q.datagramDrops)
	metric(w, "quic_pto_probes", "gauge", "Probe timeout probes on sampled connections.", q.pto)
	metric(w, "quic_authentication_failures", "gauge", "Packet authentication failures on sampled connections.", q.authFailures)
	metric(w, "quic_in_flight_bytes", "gauge", "Bytes in flight across sampled control paths.", q.inFlight)
	metric(w, "quic_congestion_window_bytes", "gauge", "Combined congestion window across sampled control paths.", q.window)
	metric(w, "quic_rtt_connections", "gauge", "Sampled connections with a positive latest and smoothed RTT.", q.measured)
	if q.measured > 0 {
		metric(w, "quic_mean_smoothed_rtt_seconds", "gauge", "Mean smoothed RTT across measured control paths.", q.rttSeconds/float64(q.measured))
	}
}

type httpSample struct {
	connections, active, admitted, rejected uint64
}

func (h *httpSample) add(s http3.ServerStats) {
	h.connections += uint64(s.Connections)
	h.active += uint64(s.ActiveRequests)
	h.admitted += s.AdmittedRequests
	h.rejected += s.RejectedRequests
}

func (h *httpSample) write(w io.Writer) {
	metric(w, "http3_connections", "gauge", "Connections across HTTP/3 servers.", h.connections)
	metric(w, "http3_active_requests", "gauge", "Active HTTP/3 requests.", h.active)
	metric(w, "http3_admitted_requests_total", "counter", "HTTP/3 requests admitted since server creation.", h.admitted)
	metric(w, "http3_rejected_requests_total", "counter", "HTTP/3 requests rejected at admission since server creation.", h.rejected)
}

func metric[T uint64 | float64](w io.Writer, name, kind, help string, value T) {
	fmt.Fprintf(w, "# HELP lquic_%s %s\n# TYPE lquic_%s %s\nlquic_%s %v\n", name, help, name, kind, name, value)
}
