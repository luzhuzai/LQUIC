# Choosing a congestion controller for uploads

The [controller diagnostics workflow](../../.github/workflows/network-profiles.yml) runs all six LQUIC sender modes and the quic-go default in every profile. Each sender uploads to its own implementation using one QUIC v1 connection. The setting controls the sender only. Application requests, interactive latency, competing flows, mobile handoffs and real network paths require separate measurements.

| Profile | Added RTT | Random loss per direction | Limit per direction | Question |
| --- | ---: | ---: | ---: | --- |
| short | 2 ms | 0% | 200 Mbit/s | Can the sender sustain a fast nearby path? |
| long | 80 ms | 0% | 100 Mbit/s | Can it fill a link with a large bandwidth-delay product? |
| limited | 20 ms | 0% | 8 Mbit/s | Can it saturate a modest uplink with little waiting at the end? |
| loss | 25 ms | 1% | 100 Mbit/s | How much throughput survives random losses? |
| severe | 80 ms | 2% | 20 Mbit/s | How consistent is recovery on a long, lossy link? |

### Large transfers on long paths

`long-bulk` repeats the `long` path with the following explicit settings on the LQUIC receiver. The quic-go endpoint uses its usual defaults. The initial credit stays at 1 MiB. The stream can grow to 4 MiB after sustained reads. Streams still share a 32 MiB connection budget for buffered payload. The process also needs memory for metadata and transport state. Check available memory and the number of concurrent active streams before raising a limit.

```go
cfg := &lquic.QUICConfig{
    MaxStreamBufferedBytes: 4 << 20,
    AutoTuneReceiveWindow: true,
    QuarterWindowUpdates: true,
}
```

The server reports this option in the stream receipt. The regular paired matrix rejects these records. The workflow exercises both long-path profiles and the four other path conditions.

## Reading the results

Start with the profiles closest to your observed RTT, loss and uplink capacity. For large uploads, compare the median verified Mbit/s across ten blocks. The paired ratio divides each controller's goodput by quic-go's in the same block, then takes the median of those ten ratios. A ratio of 1 means parity in that statistic.

For similar throughput, prefer smaller drain times and a narrow goodput interquartile range (IQR). Drain time is the measured stream's elapsed time beyond the ten-second send budget. It includes the final blocking write, any queued data, loss recovery, FIN and the verified receipt. It cannot predict HTTP/3 P99. The IQR is the difference between the inclusive 75th and 25th percentiles in Mbit/s. A large IQR compared with the difference between senders warrants a longer test on your target path.

The `auto` row includes every automatic-mode upload, even if the controller never switched. The report also counts uploads with a switch, total switches and uploads that finished on BBRv1. A switch back to NewReno counts as a second transition. These counters include warm-up. To audit older runs with five LQUIC senders, use the scripts from the measured revision. Those runs provide no measurements for `auto`.

The controller order varies within each block using seed 9369. Linux netem independently samples random loss on each direction. Loss sequences can differ between uploads. The queue limit is two nominal round-trip bandwidth-delay products in 1200-byte packets, rounded up with a minimum of 64. The observed drop counts include queue overflows, even when configured random loss is zero. netem rate shaping and host scheduling can introduce bursts. These single-host diagnostics are descriptive. [Formal testing](README.md#full-two-host-matrix) still requires two independent machines.

## Reproducing a profile

Use a disposable Linux runner with Go, Python 3.10+, iproute2, ethtool, OpenSSL and passwordless sudo. Start from a clean checkout in `experiments/network`. The script creates temporary namespaces and replaces the netem settings on their private veth devices only. The probe executes as the invoking user. Each upload gets a fresh topology, a two-second warm-up stream and a ten-second timed stream on the same connection. Each profile runs ten blocks of seven uploads, for a total of 70 uploads and at least 14 minutes.

```sh
sudo modprobe sch_netem
dir=$(mktemp -d)
go build -mod=readonly -buildvcs=true -o "$dir/netprobe" .
python3 -B profiles.py loss "$dir/loss" --binary "$dir/netprobe"
python3 -B profiles.py loss "$dir/loss" --audit "$(git rev-parse HEAD)"
```

Each workflow artifact contains the receiver logs, trial records and, when complete, the report. The audit runs offline and reads only `trials.jsonl`. It requires the expected revision, controller sequence, duration, verified receipts and bidirectional traffic. Loss profiles must also observe netem drops in both directions across the run. The audit relies on trusted trial records. A failed trial invalidates the profile and remains in the evidence.

## Controller design

Set the sending endpoint's `QUICConfig.CongestionControl` before establishing a connection. Changing the receiver alone does not select a different controller for an upload.

- `newreno` is the default. It halves the window per congestion event as specified by [RFC 9002 §7.3.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.3.2). Like [XQUIC NewReno](https://github.com/alibaba/xquic/blob/f1528a8d91fc52ed662df147c2efab4e00a4e88c/src/congestion_control/xqc_new_reno.c#L97-L146), it increases the window gradually as bytes are acknowledged. LQUIC carries fractional credit through small ACKs.
- `auto` starts on NewReno and can try BBRv1 when repeated losses occur without much RTT growth. It can return to NewReno on the same connection. Compare this mode against both fixed controllers on your target path.
- `reno` retains 70% on loss subject to a two-segment minimum, drawing on [quic-go Reno](https://github.com/quic-go/quic-go/blob/v0.66.0/internal/congestion/reno_sender.go) and the base reduction in [Chromium's QUICHE](https://github.com/google/quiche/blob/0166b90f63b1d2d24d51a1b15845d38a4fe6a89c/quiche/quic/core/congestion_control/tcp_cubic_sender_bytes.cc#L75-L80). It counts full segments that fit in a window for growth but credits actual acknowledged bytes. QUICHE also has [proportional rate reduction](https://github.com/google/quiche/blob/0166b90f63b1d2d24d51a1b15845d38a4fe6a89c/quiche/quic/core/congestion_control/prr_sender.cc). LQUIC retains its own pacing and checks that the entire datagram fits the send budget.
- `cubic` uses [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438.html#section-4.6). When less than one segment is available, a reduced flight may reflect packet granularity. LQUIC uses the full window in that case and actual flight for an underused path.
- `bbr` and `bbr2` use the [local bandwidth and RTT models](../../internal/congestion). Evaluate both throughput and delay under contention before using a result from an isolated flow.

Following the repair priority in the [quic-go framer](https://github.com/quic-go/quic-go/blob/v0.66.0/framer.go#L160-L205), LQUIC searches up to 128 pending frames to place missing data before later offsets on that stream, stopping at control frames and encryption boundaries. In congestion avoidance, single-path window controllers restrict write-ahead to approximately two flights with a 16-frame floor and a 128-frame ceiling.

### Rate samples during BBRv1 probes

A 200 ms ProbeRTT can span many delivery rounds on a short path. The four-packet cap limits delivery independently of capacity. LQUIC keeps timing the probe but excludes these rounds from the ten-round bandwidth history, even for probe packets acknowledged after exit. [QUICHE](https://github.com/google/quiche/blob/0166b90f63b1d2d24d51a1b15845d38a4fe6a89c/quiche/quic/core/congestion_control/bbr_sender.cc#L623-L641) marks the sampler application-limited during this phase. With LQUIC a genuine capacity decrease during the probe can leave the previous maximum in the history for up to ten subsequent ordinary delivery rounds.

The adaptive receiver experiment draws on [quic-go's credit updates](https://github.com/quic-go/quic-go/blob/v0.66.0/flow_controller_base.go#L33-L70) and its [25% update threshold](https://github.com/quic-go/quic-go/blob/v0.66.0/internal/protocol/params.go#L26-L27). LQUIC retains its own RTT and consumption tests and explicit buffer budgets.
