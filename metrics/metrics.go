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
	"github.com/luzhuzai/LQUIC/server"
)

// NewHandler serves Prometheus text format 0.0.4. For each GET, collect calls
// add once per sampled connection, synchronously and serially. Do not retain
// add. Concurrent scrapes may invoke collect concurrently. A nil collect
// disables QUIC metrics. The handler retains only the callback and the fixed
// set of non-nil HTTP/3 servers used for admission counters.
//
// QUIC metrics are gauges over the current sample. Even sums of lifetime
// counts can decrease when connections leave. HTTP/3 connections are counted
// independently by the supplied servers. Queue and blocking metrics cover
// only connections with EnablePerformanceStats set at creation.
func NewHandler(collect func(add func(lquic.ConnectionStats)), servers ...*http3.Server) http.Handler {
	return NewHandlerWithNativeServers(collect, nil, servers...)
}

func sourceSet[T any](servers []*T) map[*T]struct{} {
	if len(servers) == 0 {
		return nil
	}
	sources := make(map[*T]struct{}, len(servers))
	for _, srv := range servers {
		if srv != nil {
			sources[srv] = struct{}{}
		}
	}
	return sources
}

// NewHandlerWithNativeServers works like NewHandler and also reports worker
// queue drops for a fixed set of native QUIC servers. Nil entries and duplicate
// pointers are ignored. Each GET reads the lifetime counts, including those of
// closed servers. Rebuild the handler to replace a server. A nil collect still
// allows server metrics. With no native sources the two native series are absent.
func NewHandlerWithNativeServers(collect func(add func(lquic.ConnectionStats)), native []*server.Server, servers ...*http3.Server) http.Handler {
	sources, endpoints := sourceSet(servers), sourceSet(native)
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
		if len(endpoints) > 0 {
			var drops uint64
			for srv := range endpoints {
				drops += srv.WorkerQueueDrops()
			}
			metric(w, "native_server_sources", "gauge", "Distinct native servers registered with this handler.", uint64(len(endpoints)))
			metric(w, "native_worker_queue_drops_total", "counter", "Inbound UDP datagrams dropped at worker queue packet or byte limits since server start.", drops)
		}
	})
}

type quicSample struct {
	keepAlive, datagramDrops                                            uint64
	connections, packetsSent, packetsReceived, bytesSent, bytesReceived uint64
	lost, pto, authFailures, inFlight, window, measured                 uint64
	rttSeconds                                                          float64

	streamBytes, retransmitQueuedBytes                     uint64
	profiled, peakPending, queueFull, flowBlocked          uint64
	congestionBlocked, pacingBlocked, amplificationBlocked uint64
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
	if p := s.Performance; p != nil {
		q.profiled++
		q.streamBytes += p.StreamBytes
		q.retransmitQueuedBytes += p.RetransmitQueuedBytes
		q.peakPending = max(q.peakPending, uint64(p.QueueHigh))
		q.queueFull += p.QueueFull
		q.flowBlocked += p.FlowBlocked
		q.congestionBlocked += p.CongestionBlocked
		q.pacingBlocked += p.PacingBlocked
		q.amplificationBlocked += p.AmplificationBlocked
	}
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
	metric(w, "quic_performance_connections", "gauge", "Sampled connections with performance statistics enabled.", q.profiled)
	if q.profiled > 0 {
		metric(w, "quic_stream_sent_bytes", "gauge", "STREAM payload bytes in packets composed on profiled connections, including repeats.", q.streamBytes)
		metric(w, "quic_stream_retransmit_queued_bytes", "gauge", "STREAM payload bytes queued for retransmission on profiled connections, including repeats.", q.retransmitQueuedBytes)
		metric(w, "quic_peak_pending_frames", "gauge", "Largest recorded pending frame count on any sampled connection with performance statistics.", q.peakPending)
		metric(w, "quic_send_queue_full_events", "gauge", "Full send queue events recorded on sampled connections.", q.queueFull)
		metric(w, "quic_flow_control_blocked_events", "gauge", "Flow control blocks recorded on sampled connections.", q.flowBlocked)
		metric(w, "quic_congestion_blocked_events", "gauge", "Congestion control blocks recorded on sampled connections.", q.congestionBlocked)
		metric(w, "quic_pacing_blocked_events", "gauge", "Packet pacing blocks recorded on sampled connections.", q.pacingBlocked)
		metric(w, "quic_amplification_blocked_events", "gauge", "Anti-amplification limit blocks recorded on sampled connections.", q.amplificationBlocked)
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
