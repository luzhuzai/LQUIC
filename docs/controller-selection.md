# Choosing a QUIC upload controller

[中文](controller-selection.zh-CN.md) · [Test configuration](../experiments/network/PROFILES.md) · [Development run at 77af560](https://github.com/luzhuzai/LQUIC/actions/runs/50241198504)

Set the controller on the sending endpoint. For sustained uploads over a long path, also check whether the receiver grants stream credit quickly enough. Measure HTTP/3 request tails, short file completion and competition with other flows separately.

## Median verified goodput

Values are Mbit/s across ten blocks. The first column lists added RTT, the rate cap in each direction and the probability of random loss in each direction. Rate-limited queues can also overflow at zero injected loss.

| RTT · Mbit/s · loss per direction | NewReno | Reno | CUBIC | BBR | BBRv2 | quic-go |
|---|---:|---:|---:|---:|---:|---:|
| 2 ms · 200 · 0% | 189.39 | 189.38 | 189.39 | 83.55 | 188.48 | 190.04 |
| 80 ms · 100 · 0% | 59.42 | 66.89 | 66.89 | 53.53 | 64.53 | 93.75 |
| 80 ms · 100 · 0% ¹ | 93.86 | 93.86 | 93.86 | 91.25 | 92.40 | 93.75 |
| 20 ms · 8 · 0% | 7.57 | 7.57 | 7.57 | 7.44 | 7.56 | 7.59 |
| 25 ms · 100 · 1% | 7.64 | 9.44 | 5.62 | 86.03 | 36.19 | 10.90 |
| 80 ms · 20 · 2% | 1.25 | 1.86 | 1.55 | 13.43 | 10.12 | 2.32 |

¹ Only the LQUIC receiver uses the adaptive configuration below. All other rows use default receive settings. The quic-go endpoints use their defaults throughout.

## Recommendations

- **Nearby, fast links.** Start with the default `newreno`. Its goodput interquartile range was 0.07 Mbit/s. For less queueing, try `bbr2`. Its median final smoothed RTT was 2.95 ms at similar throughput, compared with 7.20 ms for NewReno.
- **Long paths and large files.** Tune receive credit first. The bandwidth-delay product at 80 ms and 100 Mbit/s is about 1 MB, close to the default 1 MiB stream limit. CUBIC reached 66.89 Mbit/s with the default window and 93.86 with adaptive credit. Try `newreno` or `cubic` for goodput. For faster completion after the timer expires, `bbr2` achieved 92.40 Mbit/s with 98 ms median drain time, compared with 305 ms for CUBIC.
- **Narrow uplinks.** Try `bbr2`. On the 8 Mbit/s profile it delivered similar throughput to NewReno with 226 ms median drain time compared with 290 ms. NewReno had a smaller throughput interquartile range.
- **Persistent random loss.** Test `bbr` first. Its median paired goodput ratios to quic-go were 7.95 and 5.72 on the two lossy profiles. Approximate 95% paired bootstrap intervals across ten blocks were 7.32–8.27 and 5.16–5.82. For loss-based control, `reno` exceeded NewReno and CUBIC in both profiles, while trailing quic-go. Check fairness separately where losses signal queue congestion or other traffic shares the link.
- **BBRv1 on short paths.** ProbeRTT no longer displaces the bandwidth estimate with samples from its four-packet cap. Goodput still varied widely at 2 ms, with an interquartile range of 56.82 Mbit/s. The median fell from 119.24 in [candidate 6366512](https://github.com/luzhuzai/LQUIC/actions/runs/50238344346) to 83.55 Mbit/s. These runs used different machines and revisions, so they cannot establish the cause of this difference.

## Configuration

```go
sender := &lquic.QUICConfig{CongestionControl: "cubic"}
receiver := &lquic.QUICConfig{
    MaxStreamBufferedBytes: 4 << 20,
    AutoTuneReceiveWindow:  true,
    QuarterWindowUpdates:   true,
}
```

Streams share the connection budget. Review concurrent stream counts, process memory and application consumption before raising limits. The payload cap excludes metadata and runtime overhead. The `reno` option was added after v0.2.0.

## Scope

Two Linux network namespaces on one host communicate through netem. Each profile randomly orders five LQUIC senders and quic-go v0.66.0 in ten blocks, for 360 single-stream QUIC v1 uploads. Each connection warms up for two seconds and measures for ten seconds plus the time to finish writing and receive a verified SHA-256 receipt. Drain time measures this extra interval. Smoothed RTT is the sender’s estimate at completion. Profiles run on separate runners. Individual drop positions are random.

The [audit tool](../experiments/network/profiles.py) checks the revision, endpoints, negotiated version and receipts. The [release criteria](release-validation.md) also require independent Linux hosts, sustained testing and production evidence.
