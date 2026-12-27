# Release validation

The [v1.0.0 measurements](performance/v1.0.0/README.md) accompany the first stable release after v0.4.0. This document describes the validation protocol and its targets. Simulate both pinned applications on the same two Linux machines. Public deployment, customer traffic and a separate production observation period are outside this milestone. Use the full Git commit to identify a candidate. Only [published releases](https://github.com/luzhuzai/LQUIC/releases) mark completed milestones.

## v1.0.0 acceptance

| Requirement | Evidence for the exact candidate |
| --- | --- |
| Two-host canary | Run separate drills for goproxy and go-containerregistry on two distinct Linux hosts. Compare the candidate to the published v0.4.0 build in one observation window. Retain the application version, workload, source license, machine IDs and verified results. |
| Monitoring | Measure both cohorts. Record request counts, completions, failures, P50, P99, CPU time and peak resident memory. Retain the underlying time series and predeclared service objectives. |
| Rollback | Stop new candidate assignments, drain in-flight operations, restore the previous build and observe a new window with zero candidate requests and successful work on v0.4.0. |
| Independent security review | Record the reviewer, scope, reviewed commit, findings and retest result. Close every finding. Review the original report independently of automated checks. |
| Performance and machine load | Meet every applicable bound below against quic-go v0.66.0. Retain the five paired comparisons, scale comparison and separate fixed-load and saturated runs for each application. |

### Run the canary

Use the [private workload driver](../experiments/canary/README.md) with a read-only goproxy cache and a local go-containerregistry registry. Keep the service on the authorized private network. On host A, send complete download jobs through an HTTP/3 client. Verify the negotiated protocol and downloaded bytes. On host B, use separate UDP listeners with equal CPU and memory limits and identical application data. The candidate must terminate QUIC itself.

1. Establish a baseline. Record the service owner, thresholds, traffic schedule, authorized scope and rollback authority. Keep unrelated processes off the test hosts.
2. Route whole jobs or sessions deterministically before connecting. Exercise a small cohort and an increased share before restoring the baseline. Count errors, failed handshakes, retries and fallbacks in the original cohort. Keep both groups active during the measured comparison.
3. Collect application and process metrics plus handshake failures, connection churn, socket counts, queue saturation and recovery. Use the [metrics handler](../metrics/README.md) on a private listener. Check worker queue drops on multi-worker servers.
4. Stop on corrupt data, a security concern or a breach of the approved limits. Perform a rollback even on a successful run. Keep the rollback measurements separate from the canary window.

### Compare performance and machine load

Use the median of per-pair LQUIC/quic-go ratios. Randomize order within each of ten pairs. Use 10,000 paired bootstrap resamples and a two-sided 95% interval. Apply each bound to the unrounded measurements. Evaluate each workload and endpoint independently.

| Comparison | Workload | Required intervals |
| --- | --- | --- |
| Saturated capacity | 1 KiB and 64 KiB HTTP/3 echoes, 64 KiB native QUIC echo | Each requests/s lower bound > 1 |
| Scheduled latency | 1 KiB HTTP/3 at 9,000 requests/s and 64 KiB at 480 requests/s | Each P50 and P99 upper bound < 1, from scheduled start through verified completion |
| Resources in **all five** workloads | Separate client and server processes | For the client, server and their sums, CPU per request upper bounds < 1 and peak RSS upper bounds ≤ 1.010 |
| [10,000 connections](../experiments/scale/README.md) | Identical bounded echo workers, one process per implementation | Throughput lower bound > 1, CPU per verified echo and P50 upper bounds < 1, peak RSS upper bound ≤ 1.010 |
| [Two-host application capacity](../tools/assurance/README.md#saturated-throughput) | Run each project separately with 16 continuous workers, alternating two fixed artifacts per cycle | Select the [capacity profile](#two-host-capacity-profiles) before testing. Use the same profile for both projects. |
| Two-host application latency and load | Replay ten jobs per second on the same hosts, separate from the canary and capacity tests | Per project, P50 and P99 upper bounds ≤ 0.95. On both hosts CPU busy fraction and process CPU per job upper bounds < 1. Peak RSS upper bounds ≤ 1.010 |

Only peak RSS uses a rounded decision. Round the final upper 95% bound of the LQUIC/quic-go ratio half up to three decimal places and compare it with 1.010. For example, 1.01009599 passes as 1.010 and 1.0105 fails as 1.011. Preserve the original bound. Never round samples or resampled medians before computing the interval. Throughput, latency and CPU decisions use unrounded bounds.

A 10% improvement in both directions is an additional target. Report it separately when the throughput lower bound reaches 1.10 and both latency upper bounds are at most 0.90. Keep all resource and capacity requirements in force.

The five workloads use 16 workers, two Go processors per process, 10 seconds of warm-up and 60 seconds of measurement per implementation per pair. Capacity runs can finish different amounts of work, so compare CPU per successful request. Peak RSS includes startup and warm-up. The sum of two process peaks is a conservative aggregate, even when the peaks occur at different times. The two-host application comparison also measures whole-machine load at equal work. Record unrelated activity and repeat contaminated runs in full. Archive failed attempts.

### Two-host capacity profiles

The default `standard` profile requires the lower 95% bound of the verified cycles/s ratio to reach 1.05 for each application. Keep this profile on other networks.

Use `link-1610` only on the designated Linux pair with a fixed 1.61 Gbit/s receive budget. Record the budget and host identities before testing. Protocol headers, control traffic and downloads crossing the measurement boundary consume part of this budget. With a 1.51 Gbit/s reference, a 5% gain would require 1.5855 Gbit/s of verified data, or 98.5% of the entire link. The fixed-link profile tests useful capacity and non-inferiority separately.

| Required per application on `link-1610` | Bound |
| --- | --- |
| LQUIC verified goodput | Lower 95% bound ≥ 1,513.4 Mbit/s, 94% of the fixed budget |
| quic-go reference quality | Lower 95% bound ≥ 1,449 Mbit/s, 90% of the budget |
| Plausible link budget | Each stack's median verified goodput ≤ 1,610 Mbit/s |
| Paired LQUIC/quic-go throughput | Median ≥ 1.00 **and** lower 95% bound ≥ 0.99 |

Compute goodput as `8 × verified_bytes / 60` in decimal bit/s. Credit only complete cycles wholly inside the measurement window. Bootstrap the median of each stack's ten rates using the same round indices as the paired comparison. The denominator for the 94% floor is the declared budget. Report actual interface utilization and payload per received byte separately when counters are available.

The 1% margin applies only to uncertainty in the throughput comparison. A lower median still fails. A passing comparison establishes non-inferiority within this margin. Report a 5% lead only when the paired lower bound reaches 1.05. Loopback results, short pilots and historical recalculations cannot qualify a two-host run. A weak reference or incompatible budget requires investigation and a fresh series. Preserve the failed attempt and its original profile.

### Verify one revision

1. From a clean checkout, run the [native suite](../.github/workflows/native.yml) including installation, browser exchange, interop, race tests, fuzz smoke tests, static analysis and dependency checks. Keep API compatibility tests as ongoing engineering checks.
2. Run the [performance workflow](../.github/workflows/performance.yml) on `codex/verify-v1.0.0`. It runs all five comparisons and the formal 10,000-connection comparison. Review errors, incomplete work, queue growth, clock discontinuities and raw measurements. Preserve all five `paired-{case}-{rate}-{attempt}` artifacts from one attempt separately from the scale artifact.
3. The [archive workflow](../.github/workflows/evidence.yml) verifies the five artifacts' digests and checks the source, peer order, completion counts, histograms, throughput and intervals. Recheck the separate scale artifact with its [offline verifier](../experiments/scale/README.md). For historical release decisions use the tools at the original tag.
4. Keep private evidence outside Git, Actions and public logs. Assemble the [review, canary and business records](../tools/assurance/README.md). Run the following from the candidate checkout with the v0.4.0 tag available. The matrix directory contains the five extracted comparison artifacts. Point the scale directory at the formal artifact containing the 20 raw scale trials. The command checks both archives and one shared review and three private reports per application.

```sh
sha=$(git rev-parse HEAD)
python3 -B benchmarks/check_release.py --private "$PRIVATE_DIR" --matrix "$MATRIX_DIR" --scale "$SCALE_DIR" \
  --sha "$sha" --capacity-profile "${CAPACITY_PROFILE:-standard}"
```

5. Check the original reports, reviewer independence, recorded thresholds and CI provenance before accepting the candidate. Automated validation establishes record consistency only. For the standard v1.0.0 procedure, the maintainer records the accepted commit in `LQUIC_V1_ACCEPTED_SHA` after checking these records. The [publisher](../.github/workflows/publish.yml) defines the checks for each tag. Keep `release/v1.0.0`, the tag, release notes and tested commit aligned. Re-evaluate any changed candidate. Never move an existing release tag.

## Earlier milestones

- **v0.3.0** covered [Linux network experiments](../experiments/network/README.md), QUIC v1 and v2, bidirectional interop, direct and impaired paths, verified streams and congestion control. Retain all 24 paired comparisons. The [controller qualification](../experiments/network/README.md#controller-qualification) selects 14 comparisons according to their intended paths. Each requires a lower bound above 1. See [controller selection](controller-selection.md).
- **v0.4.0** covered 10,000 connections, packet workers, memory reclamation within 15 seconds and a continuous four-hour run. Keep the original time series and recovery checks. Short rehearsals cannot establish this duration.

## Ongoing maintenance

Use the [compatibility workflow](../.github/workflows/api.yml) and `bash tools/apicheck/upgrade.sh v0.4.0 HEAD` on a pushed revision to exercise downstream builds, upgrades and rollbacks. These checks complement the application drill. Follow [SECURITY.md](../SECURITY.md) for reports and include operational limits and migration notes with each release.
