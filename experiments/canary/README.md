# Private HTTP/3 canary

The two Linux hosts run each application separately over HTTP/3. Both use the same pair of small and large fixtures. The client trusts a dedicated certificate, checks HTTP/3 negotiation and validates the contents of every download. Traffic stays on the private network. No public deployment is involved.

| Application | One fixed-load job |
| --- | --- |
| [goproxy v0.27.0](https://github.com/goproxy/goproxy/tree/v0.27.0) | Fetch a module's info, go.mod and ZIP in sequence from a read-only cache. Verify lengths and SHA-256 digests. |
| [go-containerregistry v0.22.1](https://github.com/google/go-containerregistry/tree/v0.22.1) | Pull a locally prepared image. Check the registry exchange, manifest, configuration and layer against the pinned fixture. |

For image pulls, both hosts independently construct the same OCI manifest from each pinned ZIP in a single uncompressed tar layer. The server seeds the registry through its in-process HTTP handler before listening. Each pull uses the upstream remote client for four GETs, including the registry ping. The client checks the manifest and config against the local digests and reads the layer to verified EOF. Count the manifest, config and layer bytes once. Recompute expected byte counts on the coordinator with `go run -mod=readonly . manifest --application go-containerregistry --cache "$OUT_CACHE"`.

### Registry storage and memory comparisons

Both stacks and the rollback server use the same offline fixture builder.
It hashes the pinned ZIP while streaming it into a pre-sized USTAR layer.
The publisher and the local registry share immutable bytes through
[the upstream blob handler interface](https://pkg.go.dev/github.com/google/go-containerregistry@v0.22.1/pkg/registry#BlobPutHandler).
Before listening, the publisher uses an
[OCI single-POST upload](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pushing-a-blob-monolithically)
for each layer of known size and digest. This avoids a temporary second TAR
in the registry's chunk assembler. The pinned registry must confirm creation
and return the expected digest. The upstream image writer then finds the
layer via HEAD and publishes the configuration and manifest. Replay keeps
all four GETs per pull. Cache scanning reuses one 16 KiB hash buffer.

Staging a digest does not publish it. The upstream HTTP handler receives
the actual upload and checks its digest as the store consumes the body
through EOF. Only then may readers access it. Each GET uses a new reader.

Run `go -C experiments/canary test -race ./...` from the repository root
to exercise failed uploads, range reads and layer boundaries. Compare
related builds with the same fixtures and registry storage. Changes in
startup allocation can move garbage collection into or out of the timed
window. Retain the entire RSS trace and report the observed peak.

## Prepare the two hosts

Build `canary` with Go 1.27.5 and the same options for the candidate and the previous release. To build the previous version, copy the identical canary module into an extracted v0.4.0 source tree. Its relative replacement selects that tree. Keep each source commit and binary digest. For Linux amd64 run in each `experiments/canary` directory:

```sh
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -mod=readonly -trimpath -o "$OUT" .
```

Use a dedicated private directory with the same absolute path on both hosts. Keep raw records out of Git. Place `observe.py`, [linux_sample.py](../../tools/assurance/linux_sample.py) and the candidate executable named `current` there. Put the previous executable named `stable` only on the server. The server needs a dedicated `tls.pem` and `tls.key` for `canary.lquic.test`. The client needs the issuing CA in `tls.pem` or the dedicated self-signed public certificate. Keep the key only on the server. Restrict UDP 4433 and 4434 to the client. Check both machines' clocks before starting.

Prepare matching caches with the three files for each pinned version. This example uses the project's checksummed dependencies. Copy only this cache to the two hosts as `cache/`.

```sh
go mod download github.com/dunglas/httpsfv golang.org/x/net
base=$(go env GOMODCACHE)/cache/download
for path in github.com/dunglas/httpsfv/@v/v1.1.2 golang.org/x/net/@v/v0.65.0; do
  mkdir -p "$OUT_CACHE/$(dirname "$path")"
  for ext in info mod zip; do cp "$base/$path.$ext" "$OUT_CACHE/$path.$ext"; done
done
```

## Run from a separate coordinator

Use SSH aliases with noninteractive access to the assigned hosts. Run the following Bash commands from this directory. Use fresh private output paths. The coordinator invokes only the installed observer in the specified remote directory.

Choose the [two-host capacity profile](../../docs/release-validation.md#two-host-capacity-profiles) before starting either application. On the designated 1.61 Gbit/s pair set `export CAPACITY_PROFILE=link-1610`. Leave it unset on other networks. Use the same selection for the final offline release check.

```sh
umask 077
options=(--config "$SSH_CONFIG" --client "$CLIENT_ALIAS" --server "$SERVER_ALIAS"
         --addr "$SERVER_PRIVATE_IPV4" --directory "$REMOTE_DIR" --rate 10)
for app in goproxy go-containerregistry; do
  for mode in pilot capacity-pilot canary paired; do
    python3 -B drive.py "$mode" "$PRIVATE/$app/raw/$mode" --application "$app" "${options[@]}" || exit 1
  done
  python3 -B drive.py saturation "$PRIVATE/$app/raw/saturation" --application "$app" \
    --capacity-profile "${CAPACITY_PROFILE:-standard}" "${options[@]}" || exit 1
done
```

The two pilots exercise routing and short capacity runs. Neither counts towards acceptance. The canary starts at 10%, then sends 50% of complete jobs to the candidate for 60 seconds. After routing back, it allows five seconds for drainage and observes 60 seconds on the previous service. The server keeps per-second request counts including the rollback window. Verify that the candidate receives zero new requests and all control traffic completes. Investigate and retain every incomplete trial.

Each independent comparison uses ten randomized pairs, two Go processors per process and one active server at a time. Every trial includes a ten-second warm-up and a 60-second measurement. Run no other workloads on the hosts during the comparison. Record the same workload and admission limits for both stacks. The command fails on an incomplete job, incorrect protocol, invalid content, unexpected receipt or incomplete monitoring. Monitored RSS is a sampled peak. The [release check](../../docs/release-validation.md) separately enforces strict confidence intervals. The measurements cannot establish reviewer independence.

The scheduled comparison measures latency and machine load at the same rate. The saturation comparison continuously runs 16 workers. Each worker completes a small and a large download per cycle. Count only complete, verified cycles that start after warm-up and finish within the 60-second measurement. Keep the attempts that cross either boundary for reconciliation. No trial may overlap another on these hosts.

## Reconcile the measurements

Archive every attempt in its own directory. Preserve incomplete and failed results. The observer requests graceful shutdown after the final counter reading while the client is still available to acknowledge the server's GOAWAY. Keep the original 100 ms samples, client CSV and per-second server counts. For each 60-second interval the checker requires all 601 counter readings, including both endpoints, and recomputes peak process RSS, process CPU time and host busy ticks.

The pinned workload uses ten jobs per second, scheduled at the midpoint of each 100 ms slot on both stacks. Measure from the scheduled instant. Any job that misses the window still fails. Before testing, agree on the authorization, rollback owner and limits. The default drill requires complete downloads with matching contents, zero failed or late jobs, a P99 under 100 ms for each cohort and zero new candidate requests during rollback. Use the actual binaries sent to both hosts and the exact six files used for replay.

```sh
record=(--sha "$(git rev-parse HEAD)" --binary "$CURRENT" --cache "$OUT_CACHE"
        --owner "$OWNER" --authorization "$AUTHORIZATION")
for app in goproxy go-containerregistry; do
  for mode in canary paired saturation; do
    python3 -B report.py "$mode" --input "$PRIVATE/$app/raw/$mode" --private "$PRIVATE/$app" \
      --application "$app" --stable-binary "$STABLE" "${record[@]}"
  done
done
```

For `link-1610`, the coordinator writes `capacity-profile.json` in the raw saturation directory before the first trial. Keep it with the receipts. The reporter has no profile override. Unmarked runs retain the standard 1.05 throughput lower bound. On the fixed link the report also gives the 95% bounds for each stack's verified bit/s. Each application must meet the [profile limits](../../docs/release-validation.md#two-host-capacity-profiles).

Store the reports and raw inputs outside the repository. The tool keeps failure records and refuses to overwrite evidence. Both latency upper bounds must be at most 0.95 for each application. Equal-load CPU and host utilization upper bounds must be below one. Each host’s peak RSS upper bound must be at most 1.010 after rounding half up to three decimal places. Report 10% improvements separately. The [full offline check](../../tools/assurance/README.md) also needs an independent review at the private root and benchmark archives for that exact revision.
