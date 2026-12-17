# Optional Prometheus metrics

Import `github.com/luzhuzai/LQUIC/metrics` and register the handler on an existing private diagnostics mux. For HTTP/3 server metrics alone, use `mux.Handle("/metrics", metrics.NewHandler(nil, srv))`. The handler opens no listener and provides no authentication. Keep it off the public service mux.

The [runnable example](example_test.go) also samples a pooled client connection. For native QUIC, call `add(conn.Stats())` once per selected connection in the callback. Each GET collects a fresh sample. Keep the callback bounded, safe for concurrent scrapes and synchronous within each scrape. The exporter keeps no per-connection history. Output contains fixed metric names without labels, addresses, connection IDs or request data.

- `lquic_http3_admitted_requests_total` and `lquic_http3_rejected_requests_total` count admission decisions across a fixed set of servers. For example, `rate(lquic_http3_rejected_requests_total[5m])` measures rejections per second. Admission includes requests that later fail.
- `lquic_quic_*` gauges describe only the connections supplied by the callback. Sums of packet counts and bytes can decrease as connections leave. Avoid applying `rate()` to these gauges.
- `lquic_quic_mean_smoothed_rtt_seconds` averages control paths with positive latest and smoothed RTT. When none qualify, the mean is omitted and `lquic_quic_rtt_connections` is zero.

## Investigate send delays

Set `QUICConfig.EnablePerformanceStats` before creating the connections to monitor. This opts into additional per-connection counters and timing histograms. Compare `lquic_quic_performance_connections` with `lquic_quic_connections` to check coverage. When coverage is zero, the six gauges below are absent. An enabled sample with no blocking reports zero events.

| Gauge | Meaning |
| --- | --- |
| `lquic_quic_peak_pending_frames` | Largest recorded pending frame count on any sampled connection, including control frames. This peak can predate the scrape window. |
| `lquic_quic_send_queue_full_events` | Writes that encountered a full transport send queue. |
| `lquic_quic_flow_control_blocked_events` | Stream or connection flow control limited a write. |
| `lquic_quic_congestion_blocked_events` | The congestion window prevented sending a packet. |
| `lquic_quic_pacing_blocked_events` | The pacer deferred a packet. |
| `lquic_quic_amplification_blocked_events` | The anti-amplification limit prevented transmission. |

The event gauges sum recorded occurrences over the lifetimes of the sampled connections. Retries may record multiple events for the same write. Compare cohorts with similar connection ages and sampling coverage. Track native `server.Server.WorkerQueueDrops()` separately for inbound datagrams dropped by saturated packet workers.
