# Verified uploads on two Linux hosts

This separate Go module compares LQUIC with quic-go v0.66.0 using a single bidirectional QUIC stream for each phase. It uses the local checkout via `replace`. The paired runner does not change host networking. The separate Linux preflight creates temporary network namespaces on a disposable runner. Use an isolated test network with two authorized machines, a dedicated server certificate and a private key kept only on the receiving host. The test service authenticates the server, accepts incoming uploads and discards the payload after hashing it. Restrict UDP access to the sending host.

For an independent check of available bandwidth, see [measuring steady UDP capacity](../../docs/throughput.md).

## Build

Use the same clean commit on each host. From `experiments/network`, run with Go 1.27.5 or newer and Python 3. Keep binaries, certificates and results outside the checkout so the Go VCS metadata stays clean.

```sh
go test -mod=readonly -race ./...
python3 -B -m unittest test_paired test_netns test_matrix test_profiles test_udp_capacity
go build -mod=readonly -buildvcs=true -o /tmp/netprobe .
```

## Receiver

Run these in separate terminals on host B. Replace the example IP and paths. Use two consecutive UDP ports for the two implementations. Stop both processes when the experiment finishes.

```sh
/tmp/netprobe -serve -side L -addr 192.0.2.2:4433 -cert /tmp/server.pem -key /tmp/server.key
/tmp/netprobe -serve -side Q -addr 192.0.2.2:4434 -cert /tmp/server.pem -key /tmp/server.key
```

## Sender

On host A, use the numeric IP of B and a DNS name covered by its certificate. Supply the trusted public certificate or CA. By default each receiver supports v1 and v2. `--version` pins the client and the measured wire version must match. The `--cc` setting controls the LQUIC sender only. Repeat with `newreno`, `reno`, `cubic`, `bbr`, `bbr2` and `auto` using a fresh output directory each time. The default `newreno` halves the congestion window on loss. The optional `reno` variant retains 70% of the window. Both enforce a minimum of two datagrams.

```sh
python3 -B paired.py /tmp/direct-v1 --binary /tmp/netprobe --host 192.0.2.2 --name receiver.example --cert /tmp/ca.pem --version 1 --cc newreno
python3 -B paired.py /tmp/weak-v2 --binary /tmp/netprobe --host 192.0.2.2 --name receiver.example --cert /tmp/ca.pem --version 2 --cc cubic --delay-ms 25 --loss 0.01
```

Add `--smoke` to run one short pair, including on loopback. This checks connectivity and data integrity only. It writes no performance verdict.

## Full two-host matrix

Keep both dual-version receivers running on host B. On host A, run the following with a new output directory, the address of B, and the name and trust anchor for its certificate.

```sh
python3 -B matrix.py run /tmp/network-matrix --binary /tmp/netprobe --host 192.0.2.2 --name receiver.example --cert /tmp/ca.pem
python3 -B matrix.py audit /tmp/network-matrix --revision "$(git rev-parse HEAD)"
```

The matrix runs QUIC v1 and v2 on both the direct path and an impaired path with 25 ms upload delay and 1% upload loss. Override both positive values with `--delay-ms` and `--loss`. For each version and path it verifies one LQUIC Cubic upload to quic-go and one quic-go upload to LQUIC, then runs ten paired rounds of each of the six LQUIC sender modes against quic-go. Both senders run on A, with the receiver selected by its UDP port on B. Cross-implementation uploads check interoperability only and do not enter the performance comparisons.

Allow at least 9 hours 29 minutes 20 seconds for 488 sequential uploads plus setup, handshakes and receipt processing. Plan for sustained network use. Keep the evidence directory intact. An incomplete trial stops the run. The final report evaluates all 24 paired scenarios individually, and a throughput miss in any scenario produces a nonzero exit. The offline audit recomputes goodput and intervals from the raw records for the specified commit, checks the seeded trial order, settings and endpoint identities across the matrix, and ignores any saved verdict. These consistency checks assume the raw records are trusted.

For a connectivity check, add `--smoke` to `matrix.py run`. This produces 56 short uploads and no performance summary. The audit rejects smoke records. The GitHub preflight exercises this mode on loopback and separately tests isolated namespaces. Formal measurements need two authorized, independently provisioned Linux hosts with a working UDP route.

## Controller qualification

Choose the target paths before running the matrix. For this release, a controller must beat the default **quic-go** sender in its intended upload environment on both QUIC versions. The fixed assignment covers all six modes. The labels describe the conditions under test, not a claim about other production paths.

| Path | Sender modes required to win | Why test here |
| --- | --- | --- |
| Direct, no injected delay or loss | NewReno, Reno, CUBIC, auto | Compare window growth and pacing on a nearby link. |
| 25 ms extra uplink delay, 1% random uplink loss | BBRv1, BBRv2, auto | Compare delivery-rate models where loss alone is a poor estimate of capacity. |

Use the same complete run for the two reports. Preserve the raw files and the original exit status even when a diagnostic setting misses the all-path target.

```sh
python3 -B matrix.py qualify /tmp/network-matrix --revision FULL_COMMIT
```

- The qualifier verifies all 488 uploads from the raw records, including the 8 interop transfers. It requires the standard seed (9369), clean matching builds, separate Linux kernels, valid payload receipts, the configured controllers and the full trial schedule. A failed transfer or missing diagnostic file invalidates the run.
- For **each of 14 applicable comparisons**, the lower endpoint of the paired 95% interval for the median LQUIC/quic-go goodput ratio must be **strictly above 1.00**. Equality fails. The other 10 comparisons remain visible with the same point estimates, intervals and individual verdicts.
- `passes_qualification` is the release criterion on the 14 assigned paths. `passes_upload_matrix` from `run` and `audit` reports whether all 24 comparisons also beat quic-go under the same strict bound. A controller can qualify yet perform poorly outside its assigned paths. Retain both reports, including failed comparisons. HTTP/3 latency, resource use and compatibility have separate checks.

## Evidence and limits

- Each connection sends one warm-up stream and one timed stream. Each stream carries numbered 32 KiB chunks. The receiver returns the byte count and SHA-256 digest after EOF. Goodput includes hashing and waiting for the verified receipt. The handshake is timed separately.
- The result records the measured stream digest, reported wire version and configured sender controller. A formal run uses 10 randomly ordered pairs with at least 10 seconds of warm-up and 60 seconds of measurement per implementation per pair. The tool checks the endpoint metadata, clean Git revision and different Linux boot ID hashes. Boot IDs can differ across VMs on the same physical computer. Verify physical separation and network routing independently. Keep the configuration and toolchain fixed, and retain OS and interface statistics with the measurements.
- For `auto`, the audit checks the sender's `Stats.ActiveController` and `Stats.Switches`. Each path starts on NewReno. An odd count means the path ended on BBRv1. An even count means it ended on NewReno. Zero is valid and indicates no switch. The report counts uploads with a switch (`switched_uploads`), all transitions (`total_switches`) and uploads ending on BBRv1 (`finished_on_bbr`). These counts include warm-up and cover the current path since initialization or reset.
- For a nonzero delay or loss, a bounded client-local UDP relay applies a fixed upstream delay and seeded independent packet drops from the handshake onward. The sender caps packets at 1,200 bytes. The return direction passes through the same relay without added delay or drops. The relay trusts the first local UDP source. Use a dedicated sender without untrusted local processes. The tool checks forwarding in both directions, the minimum time held in the upstream queue, actual drops in lossy formal trials and wall-clock interruptions. Counts include the handshake and can include connection teardown. The measured result includes relay costs. Check CPU saturation and OS UDP drops before interpreting the result. Direct tests use the endpoints' normal MTU discovery.
- Keep `environment.json`, `trials.jsonl` and `summary.json` together. Durations and RTT are in nanoseconds. Packet counters include warm-up. The summary uses 10,000 paired bootstrap samples. The standalone upload test requires the lower 95% bound for the median LQUIC/quic-go goodput ratio to exceed 1.00. Failed trials, invalid evidence and ties fail. The `lower_bound_at_least_parity` flag is diagnostic.
- One scenario establishes no result for download, request latency, connection scaling, congestion fairness or any other release criterion. Keep each controller, network condition and QUIC version separate.

## Single-host Linux preflight

The `Single-host Linux QUIC preflight` workflow runs on a disposable Ubuntu runner. It can be dispatched manually or triggered by a push to `codex/verify-v0.3.*`. It runs one job for each QUIC version. To reproduce one job after building the binary, run the following as a regular user with passwordless sudo, iproute2, ethtool, util-linux, OpenSSL and the Linux netem module available.

```sh
python3 -B netns.py --version 1 --binary /tmp/netprobe /tmp/preflight-v1
```

Each trial creates two fresh network namespaces joined by a private veth pair. There is no default route. The runner configures 5 ms delay and 2% random loss on each direction. Network setup uses sudo. Both probe processes run under the invoking user's UID and GID with supplementary groups cleared. Temporary keys stay outside the results directory. Cleanup removes the namespaces created by the trial.

For each QUIC version the script runs eight trials. Six cover the LQUIC sender modes with an LQUIC receiver. Two check LQUIC Cubic to quic-go and quic-go to LQUIC. Both endpoints explicitly pin the tested version. The additional loopback smoke test exercises both default dual-version receivers with clients pinned to v1 and v2.

Each trial requires both verified receipts, at least 1 second of warm-up and 5 seconds of measurement, a matching wire version, a smoothed RTT of at least 8 ms, a positive congestion window, a declared sender loss and increases in packet and drop counters for both netem queues. The delay check allows 20% timing tolerance. A run with no observed drops fails. Queue counters describe the entire trial, including handshake traffic. Kernel drops and QUIC declared losses need not match. Keep the raw JSON and logs from the workflow artifact.

This preflight checks reliable uploads and cross-implementation compatibility on one kernel. It provides no two-host throughput verdict, controller fairness measurement, throughput comparison or release approval. Use the paired runner on separate machines for the upload comparison.

For each namespace trial, the preflight saves the first handshake on each LQUIC endpoint as a separate `*.sqlog` file. This diagnostic uses a bounded asynchronous recorder with a 256 KiB file limit. A process killed by the timeout can leave a partial final record. Match packet numbers within each encryption level and direction. The trace excludes payloads and keys. It does not contain ACK ranges or the exact order of kernel drops. Keep `-handshake-qlog` off for throughput comparisons.

### Two Linux guests on one runner

[Guest interop](../../.github/workflows/network-vms.yml) boots two diskless Linux guests with QEMU on Ubuntu. A Unix socket carries Ethernet traffic between them. The server holds the ephemeral TLS private key. Only the public certificate is included on the client. The test checks 56 short uploads, including both directions of interop, the two QUIC versions, direct and impaired paths, and all six LQUIC sender modes. Both endpoints must report a clean build of the expected commit and distinct Linux boot identifiers.

The uploaded logs can be checked with `python3 -B vm/smoke.py --log /path/to/client.log --revision FULL_COMMIT`. The guests share a physical runner and the transfers use short measurement windows. Do not use these observations to estimate production throughput or to replace the two-host release matrix.

## Controller selection

Run the [Linux profiles](PROFILES.md) to compare the controllers across RTT, capacity and loss conditions. These single-host diagnostics measure bulk uploads. They are separate from the paired release matrix above.
