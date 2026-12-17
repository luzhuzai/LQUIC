# Verified uploads on two Linux hosts

This separate Go module compares LQUIC with quic-go v0.66.0 using a single bidirectional QUIC stream for each phase. It uses the local checkout via `replace`. The paired runner does not change host networking. The separate Linux preflight creates temporary network namespaces on a disposable runner. Use an isolated test network with two authorized machines, a dedicated server certificate and a private key kept only on the receiving host. The test service authenticates the server, accepts incoming uploads and discards the payload after hashing it. Restrict UDP access to the sending host.

## Build

Use the same clean commit on each host. From `experiments/network`, run with Go 1.27.5 or newer and Python 3. Keep binaries, certificates and results outside the checkout so the Go VCS metadata stays clean.

```sh
go test -mod=readonly -race ./...
python3 -B -m unittest test_paired test_netns
go build -mod=readonly -buildvcs=true -o /tmp/netprobe .
```

## Receiver

Run these in separate terminals on host B. Replace the example IP and paths. Use two consecutive UDP ports for the two implementations. Stop both processes when the experiment finishes.

```sh
/tmp/netprobe -serve -side L -addr 192.0.2.2:4433 -cert /tmp/server.pem -key /tmp/server.key
/tmp/netprobe -serve -side Q -addr 192.0.2.2:4434 -cert /tmp/server.pem -key /tmp/server.key
```

## Sender

On host A, use the numeric IP of B and a DNS name covered by its certificate. Supply the trusted public certificate or CA. By default each receiver supports v1 and v2. `--version` pins the client and the measured wire version must match. The `--cc` setting controls the LQUIC sender only. Repeat with `newreno`, `cubic`, `bbr` and `bbr2` using a fresh output directory each time.

```sh
python3 -B paired.py /tmp/direct-v1 --binary /tmp/netprobe --host 192.0.2.2 --name receiver.example --cert /tmp/ca.pem --version 1 --cc newreno
python3 -B paired.py /tmp/weak-v2 --binary /tmp/netprobe --host 192.0.2.2 --name receiver.example --cert /tmp/ca.pem --version 2 --cc cubic --delay-ms 25 --loss 0.01
```

Add `--smoke` to run one short pair, including on loopback. This checks connectivity and data integrity only. It writes no performance verdict.

## Evidence and limits

- Each connection sends one warm-up stream and one timed stream. Each stream carries numbered 32 KiB chunks. The receiver returns the byte count and SHA-256 digest after EOF. Goodput includes hashing and waiting for the verified receipt. The handshake is timed separately.
- The result records the measured stream digest, reported wire version and configured sender controller. A formal run uses 10 randomly ordered pairs with at least 10 seconds of warm-up and 60 seconds of measurement per implementation per pair. The tool checks the endpoint metadata, clean Git revision and different Linux boot ID hashes. Boot IDs can differ across VMs on the same physical computer. Verify physical separation and network routing independently. Keep the configuration and toolchain fixed, and retain OS and interface statistics with the measurements.
- For a nonzero delay or loss, a bounded client-local UDP relay applies a fixed upstream delay and seeded independent packet drops from the handshake onward. The sender caps packets at 1,200 bytes. The return direction passes through the same relay without added delay or drops. The relay trusts the first local UDP source. Use a dedicated sender without untrusted local processes. The tool checks forwarding in both directions, the minimum time held in the upstream queue, actual drops in lossy formal trials and wall-clock interruptions. Counts include the handshake and can include connection teardown. The measured result includes relay costs. Check CPU saturation and OS UDP drops before interpreting the result. Direct tests use the endpoints' normal MTU discovery.
- Keep `environment.json`, `trials.jsonl` and `summary.json` together. Durations and RTT are in nanoseconds. Packet counters include warm-up. The summary uses the repository's 10,000 paired bootstrap samples. The upload criterion requires the **lower bound of the 95% interval for the median LQUIC/quic-go goodput ratio to be at least 0.95**. A failed trial, invalid evidence or a lower bound below 0.95 yields a nonzero exit status. This criterion allows a 5% margin. The separate `lower_bound_at_least_parity` field requires a lower bound of 1.00 or higher.
- One scenario establishes no result for download, request latency, connection scaling, congestion fairness or any other release criterion. Keep each controller, network condition and QUIC version separate.

## Single-host Linux preflight

The `Single-host Linux QUIC preflight` workflow runs on a disposable Ubuntu runner. It can be dispatched manually or triggered by a push to `codex/verify-v0.3.*`. It runs one job for each QUIC version. To reproduce one job after building the binary, run the following as a regular user with passwordless sudo, iproute2, ethtool, util-linux, OpenSSL and the Linux netem module available.

```sh
python3 -B netns.py --version 1 --binary /tmp/netprobe /tmp/preflight-v1
```

Each trial creates two fresh network namespaces joined by a private veth pair. There is no default route. The runner configures 5 ms delay and 2% random loss on each direction. Network setup uses sudo. Both probe processes run under the invoking user's UID and GID with supplementary groups cleared. Temporary keys stay outside the results directory. Cleanup removes the namespaces created by the trial.

For each QUIC version the script runs LQUIC uploads using each of the four controllers with an LQUIC receiver. It also runs LQUIC Cubic to quic-go and quic-go to LQUIC. Both endpoints explicitly pin the tested version. A direct quic-go v0.66.0 client connection to a default dual-version LQUIC server can fail on v2 when the peer omits `version_information`. A pinned v2 test does not exercise that negotiation path.

Each trial requires both verified receipts, at least 1 second of warm-up and 5 seconds of measurement, a matching wire version, a smoothed RTT of at least 8 ms, a positive congestion window, a declared sender loss and increases in packet and drop counters for both netem queues. The delay check allows 20% timing tolerance. A run with no observed drops fails. Queue counters describe the entire trial, including handshake traffic. Kernel drops and QUIC declared losses need not match. Keep the raw JSON and logs from the workflow artifact.

This preflight checks reliable uploads and cross-implementation compatibility on one kernel. It provides no two-host throughput verdict, controller fairness measurement, throughput comparison or release approval. Use the paired runner on separate machines for the upload comparison.
