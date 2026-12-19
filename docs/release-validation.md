# Release validation

A candidate is identified by its full Git commit. A branch under `codex/` is a development snapshot. Only published [GitHub releases](https://github.com/luzhuzai/LQUIC/releases) identify completed milestones.

See [controller selection](controller-selection.md) for measured examples of how receive credit, delay and random loss affect bulk uploads.

## Reproduce a candidate

1. Use a clean checkout. Record the SHA, Go version, runner type, CPU budget, network topology, configured limits and peer versions. Keep credentials and raw application traffic out of the repository.
2. Run the [native workflow](../.github/workflows/native.yml), including installation from an unrelated Go module, the browser exchange, QUIC interop, race detector, fuzz smoke tests, static analysis and dependency checks. Investigate every failure. Retain the original reports when repeating a run.
3. Run the [comparison workflow](../.github/workflows/performance.yml) on the same revision. It compares LQUIC with quic-go v0.66.0. Each cell uses separate client and server processes, two Go processors per process, 16 concurrent workers, ten randomized pairs, 10 seconds of warm-up and 60 seconds of measurement per implementation per pair.
4. Review [the evidence checker](../benchmarks/check.py) and raw artifacts for missing trials, interrupted clocks, starvation, achieved rates and incomplete histograms. A missing or invalid sample blocks the performance decision. A median alone cannot pass the gate.

| Workload | Metric | Required 95% paired bootstrap interval for LQUIC / quic-go |
| --- | --- | --- |
| HTTP/3 1 KiB and 64 KiB echoes, native QUIC 64 KiB echoes | Saturated requests per second | Lower bound at least 0.95 in each case |
| HTTP/3 1 KiB at 9,000 requests/s and 64 KiB at 480 requests/s | Scheduled start to completion, p50 and p99 | Upper bound at most 1.05 for both percentiles in both cases |

Report CPU per operation and resident memory separately. At a fixed rate, a delayed dispatch contributes to latency. The diagnostic `start_p99` and `internal_p99` measure different distributions. Do not add their percentiles or remove scheduling time. Keep OS and hardware results separate.

## Recheck an archived run

Use the [evidence workflow](../.github/workflows/evidence.yml) with the ID of a completed comparison. Changes to the audit workflow or matrix checker on the development branch recheck the latest candidate push. The workflow requires the five artifact digests to match GitHub's records for a single attempt. For an offline check, unpack all five artifacts into separate subdirectories of one directory. Run `python3 -B benchmarks/check_matrix.py DIRECTORY --sha COMMIT --check-source` with the full tested SHA available in the clone. This recomputes the benchmark source digest from the Git archive without running the archived code. The check matches the five workloads, build metadata, peer order and payload sizes, recomputes request rates and both latency percentiles, and applies the interval checks to every scenario. Verify artifact provenance and digests separately. A passing archive covers only the performance requirements for that revision.

## Additional evidence by milestone

Each milestone builds on the previous one. The following checks require additional evidence beyond successful loopback comparisons.

| Milestone | Evidence to retain |
| --- | --- |
| v0.3.0 | [Linux network experiments](../experiments/network/README.md) on two independently provisioned hosts, both QUIC versions, bidirectional interop, direct and impaired paths, congestion control settings, byte counts and verified stream receipts. Retain all 24 paired comparisons and both reports. The [controller qualification](../experiments/network/README.md#controller-qualification) requires a lower 95% bound above 1.00 against quic-go on all 14 assigned comparisons. A single-kernel namespace run exercises the tooling only. |
| v0.4.0 | [Scale and endurance](../experiments/scale/README.md) with 10,000 distinct established connections, verified traffic on every connection, worker configuration, throughput, loss, heap and socket recovery. Keep the same bounded echo worker mode on both sides and verify reclamation within 15 seconds. Retain the full four-hour time series on the verification branch. Two one-minute sweeps do not establish long-term stability. |
| v0.5.0 | A report from an independent reviewer identifying the reviewed commit, scope, unresolved findings and retest status, plus an authorized canary report with rollback results. |
| v1.0.0 | A reviewed public API baseline, documented support and maintenance ownership, repeatable upgrade and rollback results, and evidence from sustained production use. Publish an API stability commitment only after these are in place. |

## Check private evidence

Use the [offline evidence verifier](../tools/assurance/README.md) to reconcile private review, rollout, rollback and production records with the expected candidate. Keep the source reports outside the repository. Review the unresolved findings and the actual service measurements before authorizing a release. The command checks consistency only.

## Review a canary

Use the service owner's approved traffic cohort, service objectives and rollback boundaries. Record the baseline revision, deployment window, eligible requests, comparison group and who can halt the rollout. Validate that rollback restores traffic to the previous build before increasing exposure.

- Compare handshake failures by stage, HTTP status and application errors, end-to-end latency, request completion, retries and connection churn against the control group.
- Sample CPU, RSS, open sockets, queue saturation and recovery over the same time window. Register the optional [metrics handler](../metrics/README.md) on a protected diagnostics mux. Use `metrics.NewHandlerWithNativeServers` to monitor `lquic_native_worker_queue_drops_total` across a fixed set of multi-worker servers. Compare changes over the same observation window.
- Stop on data corruption, a security concern or a breach of the agreed rollback boundaries. Keep independent review details and private traffic evidence in access-controlled storage. Include only non-sensitive references in release notes.

## Maintain the API

Run the [compatibility check](../.github/workflows/api.yml) against both the latest supported baseline and the change's parent. From a clone containing both revisions, run `GOWORK=off go -C tools/apicheck run -mod=readonly . BASE HEAD` with the baseline tag or commit in place of `BASE`. The tool includes public methods on aliases to internal types. It covers the current Go platform and build tags. Exercise protocol behavior and downstream source builds separately.

From a checkout with release tags, run `bash tools/apicheck/upgrade.sh v0.2.0 HEAD` with the previous supported tag and a pushed candidate. This uses a separate module and an unchanged consumer for the upgrade and rollback. It exercises verified QUIC v2 streams, DATAGRAM and HTTP/3 echoes at 1 KiB and 64 KiB. These source-level checks do not exercise a production traffic switch.

Before each release, triage open defects and security reports using [SECURITY.md](../SECURITY.md), check supported Go versions and dependency updates, and document changes in defaults, API removals, operational limits and migration steps. After release, reconcile the release branch, tag and published release with the tested commit. Retain the verified previous build for rollback. Never move an existing release tag to a new implementation.
