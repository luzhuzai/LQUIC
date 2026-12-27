# QUIC connection scale and endurance

This standalone module starts a verified QUIC v1 server on `127.0.0.1:0` and connects local clients to its ephemeral port. There is no remote target option. A short-lived certificate and its trust store stay in memory. The process never changes host limits or network settings. Both endpoints and the load generator share a process and a heap.

## Local checks

Run from `experiments/scale` on Linux or macOS with Go 1.27.5 or later. Keep binaries and evidence outside the checkout.

```sh
go test -mod=readonly -race ./...
go vet -mod=readonly ./...
python3 -B -m unittest -v test_verify.py
go build -mod=readonly -buildvcs=true -o /tmp/scale .
/tmp/scale
/tmp/scale -impl quic-go -cycles 2
```

Defaults are four connections and four workers, a one-second warm-up, two seconds of measurement and a 100 ms pause between sweeps. A sweep opens a fresh bidirectional stream on **every original connection**. The client verifies the exact 64-byte echo with its connection and sweep numbers and checks the FIN. Errors abort the run. No reconnect or failed operation is counted as success.

## Echo server modes

Both implementations use the same echo server code. The default `-echo-mode bounded-v1` limits simultaneous echo handlers to the smaller of `-workers` and `-connections`. Client concurrency stays at that same value. Every socket, connection and stream remains real, including during setup.

The server learns each slot from the first 64-byte message on that connection. It checks the slot range, uniqueness, sweep zero, padding and FIN. On each later sweep, server workers independently take slots in ascending order, accept a fresh stream on the registered connection, verify the complete request, and echo the received bytes and FIN. Every reply must finish before workers accept another sweep. The server gets no scheduling signals or data from the client workers outside QUIC. Waiting on a slow slot can delay later slots, so compare results only within one server mode.

The older `-echo-mode per-connection-v1` keeps one handler waiting on every connection. This adds 10,000 long-lived goroutines to **each** implementation in the large run. In a Linux run at [2661be4](https://github.com/luzhuzai/LQUIC/commit/2661be4f5025c970fb4143ce78ba36c87f774cfb), quic-go retained 35,064,984 bytes above baseline after teardown, exceeding the 33,554,432-byte limit with no extra live goroutines, descriptors or sockets. That formal run failed. A separate completed ten-pair diagnostic exceeded the limit in ten quic-go runs and zero LQUIC runs. A post-teardown profile attributed most sampled live bytes to Go's goroutine allocation path. The runtime keeps descriptors for reuse after goroutines exit. The measurement includes that memory.

The original failure stands. Bounded workers change the shared application scheduler. They leave the stream workload, measurement windows, process baseline and resource limits in place. Both sides need fresh trials. `Settings.EchoMode`, each setup, warm, measure and closed record, paired receipts and summaries identify the mode. The verifier rejects missing or mixed markers. Audit historical unmarked files with the verifier from their original revision.

## Planning a large run

```sh
/tmp/scale -connections 10000 -preflight
```

Preflight opens no sockets. It checks the process soft FD limit against the current FD count, one listener, one socket per client and 64 spare descriptors. Linux also checks the width of the configured ephemeral port range. This check cannot guarantee that all ports are free or that there is enough RAM. Measure 100 and 1,000 clients first on an isolated machine and review heap, RSS and kernel socket memory. Allocate the machine and any process limits separately.

Start the following resource-intensive examples only on a provisioned test host. Use a fresh file for each run. Estimate the echo rate and the desired load before picking the pause.

```sh
/tmp/scale -connections 10000 -workers 32 -warm 10s -duration 60s -cycles 3 > /tmp/scale-10k.jsonl
/tmp/scale -connections 1000 -workers 16 -warm 1m -duration 24h -sample 1m -pause 1s > /tmp/scale-24h.jsonl
```

Each cycle runs setup, warm-up, measurement and teardown. Each phase waits for a complete sweep. The endpoints use a 30-minute idle timeout. An operation deadline defaults to 10 seconds. Use `-duration 72h` for longer tests. Change `GOMAXPROCS` externally to study scheduler parallelism and keep the compared runs identical.

## Reading the JSON lines

- Require exit status zero and a final `complete` record. A `failure` record describes the first error. A missing final record means the run is incomplete.
- `Verified`, `Elapsed`, `PerSecond`, `P50` and `P99` are cumulative for the current phase. Setup includes connection establishment and a first verified echo. Latencies measure individual operations. Throughput includes pauses, sweep barriers and periodic resource sampling. Percentiles are histogram upper bounds with less than 3.125% rounding overhead. Durations are nanoseconds.
- `Usage` reports live Go heap and objects after forced GC, stack bytes, goroutines, descriptors, sockets, cumulative process CPU time and peak RSS in bytes. Peak RSS is a high-water mark. Heap samples happen between sweeps.
- During measurement, `Delta` is relative to the end of warm-up. Elsewhere it is relative to the process baseline. Default guardrails allow 128 MiB measured live heap growth (`-growth-mib`) and 32 MiB retained after closing (`-retained-mib`). After teardown, the process must also return to baseline socket count with no more than two extra FDs and two extra goroutines within `-settle` (15 seconds by default). The recovery snapshot, including GC, must finish within this deadline. Check trends across samples and cycles even if all guardrails pass. A wall-clock discontinuity over one second invalidates a timed phase.

For a failed rehearsal, `-failure-heap /tmp/scale-failure.heap` saves a sampled Go heap profile after cleanup. The destination must be new. Inspect retained allocations with `go tool pprof -inuse_space -top /tmp/scale /tmp/scale-failure.heap`. The profile includes both endpoints and the Go runtime. Compare it with the final resource counters before attributing growth to either library. A profile collected after teardown cannot identify the peak during a live sweep.

## Server workers

Pass `-packet-workers 4` to measure four LQUIC packet schedulers on a single UDP port. The default is one. The separate `-workers` setting controls the client workload and bounded echo handlers. Compare the two packet scheduler settings with the same CPU budget, connection count and workload. Multiple workers isolate busy queues and keep a connection on the same scheduler across address changes. A full queue drops new datagrams for that worker. Read `server.WorkerQueueDrops()` on the server to distinguish this from network loss.

## Paired comparison

```sh
python3 -B paired.py /tmp/scale-smoke --binary /tmp/scale
python3 -B paired.py /tmp/scale-formal --binary /tmp/scale --formal --connections 10000 --workers 16 --packet-workers 4
python3 -B verify.py paired /tmp/scale-formal --revision "$(git rev-parse HEAD)" --workers 16 --packet-workers 4
```

Only `--formal` runs ten randomized pairs with 10 seconds of warm-up and 60 seconds of closed-loop measurement per implementation, without inter-sweep pauses. It requires a clean Linux build of the current commit. The script compares LQUIC to quic-go v0.66.0 using 95% paired bootstrap intervals for the median LQUIC/quic-go ratio. A tie on any required bound fails the v1.0.0 comparison.

| Summary metric | Measurement | Required bound |
| --- | --- | --- |
| `req/s` | Verified echoes per second | Lower bound > 1 |
| `cpu_unit` | CPU seconds per verified echo | Upper bound < 1 |
| `rss` | Peak process RSS in bytes through the final measurement sample | Upper bound ≤ 1.010 after rounding half up to three decimal places |
| `p50` | Median echo latency in microseconds at saturation | Upper bound < 1 |
| `p99` | Closed-loop echo latency in microseconds at saturation | Report separately |

CPU covers both endpoints and the load generator. The verifier subtracts cumulative CPU at the end of warm-up from the final measurement counter, converts nanoseconds to seconds and divides by the verified echo count. Peak RSS includes setup and warm-up. The verifier rejects decreasing counters and measurements with no CPU progress. Use the original verifier for historical artifacts that predate the CPU receipts. The [fixed-rate benchmarks](../../benchmarks/README.md) compare latency at equal request rates.

The runner passes `--packet-workers` only to LQUIC. It preserves each process's stdout, stderr and exit status, including the first failure. The offline check above requires 10,000 connections, ten pairs in the seeded order (default 9369), matching runtime and build details, and the original heap and recovery limits for **both** libraries. It checks every LQUIC queue-drop counter and recalculates resource deltas, throughput and the bootstrap summary from the original JSON lines. A failed cleanup invalidates the comparison even if all three performance targets were met.

Formal paired and endurance checks require `bounded-v1`. To reproduce the previous server model, run `/tmp/scale -echo-mode per-connection-v1` or add `--echo-mode per-connection-v1` to the diagnostic command below and choose a new output directory. The diagnostic verifier reads the recorded mode.

Use the expected source commit from the build when auditing downloaded evidence. Keep the complete directory with the CI run identifier. SHA-256 receipts detect changes to raw files but cannot authenticate who produced them.

### Diagnosing retained heap failures

Use a separate directory when investigating a teardown failure. The diagnostic runner always exits nonzero, even when all twenty processes succeed. Run the offline audit separately.

```sh
python3 -B paired.py /tmp/scale-diagnostic --binary /tmp/scale --formal --connections 10000 \
  --workers 16 --packet-workers 4 --diagnose-retained
```

```sh
python3 -B verify.py diagnostics /tmp/scale-diagnostic --revision "$(git rev-parse HEAD)" --workers 16 --packet-workers 4
```

Both implementations follow the same ten-pair schedule and limits. The runner continues after a failed process only if all measurements passed, the full 15-second recovery period elapsed, and the sole failure was more than 32 MiB of retained heap. The raw counters, final error, stderr and exit status must agree. The diagnostic keeps a quic-go UDP buffer size warning in both stderr and its trial receipt when present. It preserves failed trials in place. Any other error stops collection.

After all 20 trials, `diagnostics.json` reports each side's retained bytes and failure count, median echo rate, and a paired 95% bootstrap interval for the LQUIC/quic-go throughput ratio. A successful diagnostic audit verifies the recorded data only. The runner never writes `summary.json` in this mode and `verify.py paired` rejects these files. A release still needs a separate passing formal run.

## Continuous run

The [Linux endurance workflow](../../.github/workflows/endurance.yml) keeps 10,000 distinct connections active on four packet workers. It records a sample every minute, checks the commit, verifies progress on every connection, and checks reclamation after shutdown. It reports cumulative `WorkerQueueDrops` only for LQUIC and rejects a nonzero value in the endurance job. A missing counter in a quic-go report means the measurement is unavailable.

Pushes that trigger this job on a v0.4 verification branch run for 240 minutes. The development branch and default manual dispatch run a 20-minute rehearsal. Manual dispatch also accepts 60 or 240 minutes. Keep the actual elapsed time and hardware configuration with every result. Multiple short runs cannot establish continuous uptime.

After extracting one workflow artifact, check its original commit and requested duration. For a 20-minute workflow run built from the current checkout, use the following command from `experiments/scale`.

```sh
python3 -B verify.py endurance /tmp/run/results.jsonl --revision "$(git rev-parse HEAD)" --minutes 20
```

The verifier checks one setup, warm-up, cumulative measurement sequence and teardown. The workflow must also report a successful process exit. This check does not combine multiple runs or infer a longer duration.

The [paired workflow](../../.github/workflows/scale-paired.yml) uses diagnostic mode for scale changes on the development branch. Verification branches and the default manual dispatch use the formal check. The diagnostic command exits nonzero even when its record is complete. Only the formal command can produce a passing comparison.
