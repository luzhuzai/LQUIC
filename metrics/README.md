# Optional Prometheus metrics

Import `github.com/luzhuzai/LQUIC/metrics` and register the handler on an existing private diagnostics mux. For HTTP/3 server metrics alone, use `mux.Handle("/metrics", metrics.NewHandler(nil, srv))`. The handler opens no listener and provides no authentication. Keep it off the public service mux.

The [runnable example](example_test.go) also samples a pooled client connection. For native QUIC, call `add(conn.Stats())` once per selected connection in the callback. Each GET collects a fresh sample. Keep the callback bounded, safe for concurrent scrapes and synchronous within each scrape. The exporter keeps no per-connection history. Output contains fixed metric names without labels, addresses, connection IDs or request data.

- `lquic_http3_admitted_requests_total` and `lquic_http3_rejected_requests_total` count admission decisions across a fixed set of servers. For example, `rate(lquic_http3_rejected_requests_total[5m])` measures rejections per second. Admission includes requests that later fail.
- `lquic_quic_*` gauges describe only the connections supplied by the callback. Sums of packet counts and bytes can decrease as connections leave. Avoid applying `rate()` to these gauges.
- `lquic_quic_mean_smoothed_rtt_seconds` averages control paths with positive latest and smoothed RTT. When none qualify, the mean is omitted and `lquic_quic_rtt_connections` is zero.

## Monitor native server overload

Use `NewHandlerWithNativeServers` to add counters from existing `github.com/luzhuzai/LQUIC/server` instances. The optional HTTP/3 servers and connection callback work as in `NewHandler`.

```go
func registerMetrics(mux *http.ServeMux, native *server.Server, h3 *http3.Server) {
    mux.Handle("/metrics", metrics.NewHandlerWithNativeServers(nil, []*server.Server{native}, h3))
}
```

- `lquic_native_server_sources` counts distinct non-nil server pointers retained by the handler, including servers before start and after shutdown. Use a separate health check for availability. With no sources both native series are absent.
- `lquic_native_worker_queue_drops_total` sums `WorkerQueueDrops()` across those servers. Each GET reads one atomic counter per source without enabling performance statistics. The count starts at zero, stays zero in single-worker mode and remains readable after close. Replace the handler if server instances change and account for counter resets.

Use `rate(lquic_native_worker_queue_drops_total[5m])` to track inbound UDP datagrams discarded at the packet or byte limit of a worker queue. This excludes kernel and network losses. Application DATAGRAM queue drops are reported separately by `lquic_quic_datagrams_dropped`.

## Investigate send delays

Set `QUICConfig.EnablePerformanceStats` before creating the connections to monitor. This opts into additional per-connection counters and timing histograms. Compare `lquic_quic_performance_connections` with `lquic_quic_connections` to check coverage. When coverage is zero, the eight gauges below are absent. An enabled sample with no blocking reports zero events.

| Gauge | Meaning |
| --- | --- |
| `lquic_quic_stream_sent_bytes` | STREAM payload in composed packets, including repeated data. |
| `lquic_quic_stream_retransmit_queued_bytes` | STREAM payload requeued for retransmission. The same range can be queued more than once and can be canceled before transmission. |
| `lquic_quic_peak_pending_frames` | Largest recorded pending frame count on any sampled connection, including control frames. This peak can predate the scrape window. |
| `lquic_quic_send_queue_full_events` | Writes that encountered a full transport send queue. |
| `lquic_quic_flow_control_blocked_events` | Stream or connection flow control limited a write. |
| `lquic_quic_congestion_blocked_events` | The congestion window prevented sending a packet. |
| `lquic_quic_pacing_blocked_events` | The pacer deferred a packet. |
| `lquic_quic_amplification_blocked_events` | The anti-amplification limit prevented transmission. |

The event gauges sum recorded occurrences over the lifetimes of the sampled connections. Retries may record multiple events for the same write. Compare cohorts with similar connection ages and sampling coverage.

For a controller rollout, keep baseline and candidate scrapes separate. Compare the two STREAM byte gauges alongside application goodput, request latency, queue saturation and the connection count. Queued bytes can include repeated repairs and exclude payload lost without retransmission. Dividing them by sent bytes does not estimate a packet loss probability. Avoid applying counter rates to these lifetime gauges, which decrease as connections retire.
