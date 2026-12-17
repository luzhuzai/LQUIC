# Optional Prometheus metrics

Import `github.com/luzhuzai/LQUIC/metrics` and register the handler on an existing private diagnostics mux. For HTTP/3 server metrics alone, use `mux.Handle("/metrics", metrics.NewHandler(nil, srv))`. The handler opens no listener and provides no authentication. Keep it off the public service mux.

The [runnable example](example_test.go) also samples a pooled client connection. For native QUIC, call `add(conn.Stats())` once per selected connection in the callback. Each GET collects a fresh sample. Keep the callback bounded, safe for concurrent scrapes and synchronous within each scrape. The exporter keeps no per-connection history. Output contains fixed metric names without labels, addresses, connection IDs or request data.

- `lquic_http3_admitted_requests_total` and `lquic_http3_rejected_requests_total` count admission decisions across a fixed set of servers. For example, `rate(lquic_http3_rejected_requests_total[5m])` measures rejections per second. Admission includes requests that later fail.
- `lquic_quic_*` gauges describe only the connections supplied by the callback. Sums of packet counts and bytes can decrease as connections leave. Avoid applying `rate()` to these gauges.
- `lquic_quic_mean_smoothed_rtt_seconds` averages control paths with positive latest and smoothed RTT. When none qualify, the mean is omitted and `lquic_quic_rtt_connections` is zero.
