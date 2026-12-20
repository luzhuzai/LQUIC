# Release validation

**v1.0.0 is the next milestone after v0.4.0.** The planned v0.5.0 work is included in v1.0.0. Simulate both pinned applications on the same two Linux machines. Public deployment, customer traffic and a separate production observation period are outside this milestone. Use the full Git commit to identify a candidate. Only [published releases](https://github.com/luzhuzai/LQUIC/releases) mark completed milestones.

## v1.0.0 acceptance

| Requirement | Evidence for the exact candidate |
| --- | --- |
| Two-host canary | Run separate drills for goproxy and go-containerregistry on two distinct Linux hosts. Compare the candidate to the published v0.4.0 build in one observation window. Retain the application version, workload, source license, machine IDs and verified results. |
| Monitoring | Measure both cohorts. Record request counts, completions, failures, P50, P99, CPU time and peak resident memory. Retain the underlying time series and predeclared service objectives. |
| Rollback | Stop new candidate assignments, drain in-flight operations, restore the previous build and observe a new window with zero candidate requests and successful work on v0.4.0. |
| Independent security review | Record the reviewer, scope, reviewed commit, findings and retest result. Close every finding. Review the original report independently of automated checks. |
| Performance and machine load | Beat quic-go v0.66.0 on every required interval below. Retain the five paired comparisons, scale comparison and separate fixed-load and saturated runs for each application. |

### Run the canary

Use the [private workload driver](../experiments/canary/README.md) with a read-only goproxy cache and a local go-containerregistry registry. Keep the service on the authorized private network. On host A, send complete download jobs through an HTTP/3 client. Verify the negotiated protocol and downloaded bytes. On host B, use separate UDP listeners with equal CPU and memory limits and identical application data. The candidate must terminate QUIC itself.

1. Establish a baseline. Record the service owner, thresholds, traffic schedule, authorized scope and rollback authority. Keep unrelated processes off the test hosts.
2. Route whole jobs or sessions deterministically before connecting. Exercise a small cohort and an increased share before restoring the baseline. Count errors, failed handshakes, retries and fallbacks in the original cohort. Keep both groups active during the measured comparison.
3. Collect application and process metrics plus handshake failures, connection churn, socket counts, queue saturation and recovery. Use the [metrics handler](../metrics/README.md) on a private listener. Check worker queue drops on multi-worker servers.
4. Stop on corrupt data, a security concern or a breach of the approved limits. Perform a rollback even on a successful run. Keep the rollback measurements separate from the canary window.

### Compare performance and machine load

Use the median of per-pair LQUIC/quic-go ratios. Randomize order within each of ten pairs. Use 10,000 paired bootstrap resamples and a two-sided 95% interval. **Ties and intervals touching or crossing 1 fail.** Never average away a failing workload or endpoint. A lower bound above 1 is required for throughput. For elapsed time, CPU and memory, the upper bound must be below 1.

| Comparison | Workload | Required intervals |
| --- | --- | --- |
| Saturated capacity | 1 KiB and 64 KiB HTTP/3 echoes, 64 KiB native QUIC echo | Each requests/s lower bound > 1 |
| Scheduled latency | 1 KiB HTTP/3 at 9,000 requests/s and 64 KiB at 480 requests/s | Each P50 and P99 upper bound < 1, from scheduled start through verified completion |
| Resources in **all five** workloads | Separate client and server processes | CPU seconds per verified request and peak RSS upper bounds < 1 for the client, server and their sums |
| [10,000 connections](../experiments/scale/README.md) | Identical bounded echo workers, one process per implementation | Throughput lower bound > 1, CPU per verified echo and peak RSS upper bounds < 1 |
| [Two-host application capacity](../tools/assurance/README.md#application-comparison) | Run each project separately with 16 continuous workers, alternating two fixed artifacts per cycle | Verified cycles/s lower bound ≥ 1.05 per project |
| Two-host application latency and load | Replay ten jobs per second on the same hosts, separate from the canary and capacity tests | Per project, P50 and P99 upper bounds ≤ 0.95. On both hosts CPU busy fraction, process CPU per job and peak RSS upper bounds < 1 |

A 10% improvement in both directions is an additional target. Report it separately when the throughput lower bound reaches 1.10 and both latency upper bounds are at most 0.90. Never combine the two applications into one average.

The five workloads use 16 workers, two Go processors per process, 10 seconds of warm-up and 60 seconds of measurement per implementation per pair. Capacity runs can finish different amounts of work, so compare CPU per successful request. Peak RSS includes startup and warm-up. The sum of two process peaks is a conservative aggregate, even when the peaks occur at different times. The two-host application comparison also measures whole-machine load at equal work. Record unrelated activity and repeat contaminated runs in full. Archive failed attempts.

### Verify one revision

1. From a clean checkout, run the [native suite](../.github/workflows/native.yml) including installation, browser exchange, interop, race tests, fuzz smoke tests, static analysis and dependency checks. Keep API compatibility tests as ongoing engineering checks.
2. Run the [performance workflow](../.github/workflows/performance.yml) on `codex/verify-v1.0.0`. It runs all five comparisons and the formal 10,000-connection comparison. Review errors, incomplete work, queue growth, clock discontinuities and raw measurements. Preserve all five `paired-{case}-{rate}-{attempt}` artifacts from one attempt separately from the scale artifact.
3. The [archive workflow](../.github/workflows/evidence.yml) verifies the five artifacts' digests and checks the source, peer order, completion counts, histograms, throughput and intervals. Recheck the separate scale artifact with its [offline verifier](../experiments/scale/README.md). For historical release decisions use the tools at the original tag.
4. Keep private evidence outside Git, Actions and public logs. Assemble the [review, canary and business records](../tools/assurance/README.md). Run the following from the candidate checkout with the v0.4.0 tag available. The matrix directory contains the five extracted comparison artifacts. Point the scale directory at the formal artifact containing the 20 raw scale trials. The command checks both archives and one shared review and three private reports per application.

```sh
sha=$(git rev-parse HEAD)
python3 -B benchmarks/check_release.py --private "$PRIVATE_DIR" --matrix "$MATRIX_DIR" --scale "$SCALE_DIR" --sha "$sha"
```

5. Check the original reports, reviewer independence, recorded thresholds and CI provenance before accepting the candidate. Automated validation establishes record consistency only. After acceptance the maintainer sets repository variable `LQUIC_V1_ACCEPTED_SHA` to that exact commit. The [publisher](../.github/workflows/publish.yml) requires this match and successful native and performance workflows on the same commit. Keep `release/v1.0.0`, the tag, release notes and tested commit aligned. Re-evaluate any changed candidate. Never move an existing release tag.

## Earlier milestones

- **v0.3.0** covered [Linux network experiments](../experiments/network/README.md), QUIC v1 and v2, bidirectional interop, direct and impaired paths, verified streams and congestion control. Retain all 24 paired comparisons. The [controller qualification](../experiments/network/README.md#controller-qualification) selects 14 comparisons according to their intended paths. Each requires a lower bound above 1. See [controller selection](controller-selection.md).
- **v0.4.0** covered 10,000 connections, packet workers, memory reclamation within 15 seconds and a continuous four-hour run. Keep the original time series and recovery checks. Short rehearsals cannot establish this duration.

## Ongoing maintenance

Use the [compatibility workflow](../.github/workflows/api.yml) and `bash tools/apicheck/upgrade.sh v0.4.0 HEAD` on a pushed revision to exercise downstream builds, upgrades and rollbacks. These checks complement the application drill. Follow [SECURITY.md](../SECURITY.md) for reports and include operational limits and migration notes with each release.
