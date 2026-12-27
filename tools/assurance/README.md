# Private v1.0.0 release evidence

Use Python 3.9+ on Linux or macOS. Put all records and their reports in a restricted directory outside the checkout. Keep them out of Git, public logs and Actions artifacts.

```sh
sha=$(git rev-parse HEAD)
python3 -B tools/assurance/check.py "$PRIVATE_DIR" --sha "$sha" --milestone v1.0.0
```

The check reconciles the independent security review, monitored two-host canaries and rollbacks with the tested revision. Run the [two application drills](../../experiments/canary/README.md) on the same two Linux hosts. This command covers only the review and the canaries. Run [check_release.py](../../benchmarks/check_release.py) to include the business comparison, five-workload benchmark archive and scale results as described in [release validation](../../docs/release-validation.md).

Exit zero means the records are internally consistent. A human must verify reviewer independence, scope, test provenance, source licensing, authorization, thresholds, monitoring coverage and rollback against the original evidence. The Python function `tools.assurance.check.verify(directory, sha)` returns private canary metadata keyed by application directory for local cross-checks and raises `Invalid` (a `ValueError`) on failure. Never log its return value.

## File format

Place a single `review.json` and `review.report` at the private root. Create two directories under that root, `goproxy/` and `go-containerregistry/`. Each needs three pairs of regular files for the complete check, named `canary.{json,report}`, `business.{json,report}` and `saturation.{json,report}`. Each JSON file must be a single UTF-8 object up to 64 KiB. Each report must be nonempty and at most 16 MiB. All seven objects contain `sha` (the candidate) and `report_sha256` (lowercase hex digest of the corresponding report bytes) plus exactly the fields below. Use full lowercase 40-character Git IDs for LQUIC revisions.

### Independent review

In `review.json` provide `reviewer`, `scope`, `independent` (true), `unresolved` (zero) and `retest` (`passed` or `not_required`). Preserve the reviewer's assessment of this exact commit, findings, resolutions and retest rationale in `review.report`. Unresolved findings block the check.

### Two-host canary

Use one application, version, data set and network profile across the control, candidate and rollback. Split by job or session before opening connections. Confirm the protocol in use and account for failed requests and retries. Keep all traffic within the authorized environment. In `canary.report` include the upstream project and license, pinned source, build inputs, host roles and resource limits, test procedure, thresholds, cohort assignment, observed application results, monitoring series and evidence of recovery. Identify simulation traffic explicitly.

| Fields in `canary.json` | Meaning |
| --- | --- |
| `application`, `version` | Open-source project path such as `github.com/goproxy/goproxy` and the exact release tag or source commit used throughout. |
| `os`, `client_host`, `server_host` | Set `os` to `linux` for both hosts. Use distinct, stable host IDs consistent with the application comparison. |
| `owner`, `authorization`, `objectives_met` | Rollback authority, private approval reference and true when the agreed service and recovery objectives were met. |
| `cohort`, `eligible`, `previous` | Cohort description, total requests in both groups and the previous LQUIC revision. It must differ from the candidate. |
| `start`, `end`, `candidate`, `control` | Shared observation window and two samples. The candidate uses `sha`, the control uses `previous`. Their request counts must sum to `eligible`. |
| `rollback` | Object with `start`, `end`, `candidate_requests` and `restored`. After routing back and draining, observe a new window starting at or after the canary end. Require zero candidate requests and a successful sample on `previous`. |

Each sample contains exactly the fields below. Use unsigned integer counts and whole Unix seconds for windows, inclusive start and exclusive end.

- `sha`, `start` and `end` identify the monitored build and must match its assigned revision and observation window.
- `requests`, `completed` and `errors` count attempts, complete responses and failed attempts. Count every incomplete request as an error. Include HTTP or application errors that returned complete responses. Count each failure once. Each sample needs at least one success.
- `p50_us` and `p99_us` measure end-to-end latency of completed requests in microseconds.
- `cpu_us` is the increase in process user plus system CPU time in microseconds. `peak_rss_bytes` is the highest observed resident memory of that process in this window. Both must be positive. Keep separate per-build measurements even when both services run on the same host.

## Application comparison

Run this comparison separately from the canary and rollback. Use both dedicated hosts one implementation at a time. Keep the application, rate, job mix, data and host budgets identical. Pin both ends to LQUIC for L and to quic-go for Q. Verify the same protocol and application results. For a module proxy, replay pinned versions against an identical preloaded cache and verify the module bytes. Count every job from its scheduled start. Keep the load generator outside the measured transport processes when possible.

Save the schedules, binary revisions, cache manifest, protocol observations, raw completion times and resource counters in or alongside `business.report`. Keep enough detail to audit the summaries independently. The file digest protects the report against accidental mismatches. Use `business.json` for the following fields in addition to `sha` and `report_sha256`.

| Fields | Meaning |
| --- | --- |
| `application`, `version`, `os`, `client_host`, `server_host` | Same identifiers as the canary. |
| `reference` | Exact module and version string `github.com/quic-go/quic-go v0.66.0`. |
| `jobs`, `verified_bytes`, `seconds` | Positive integers giving the fixed job count, verified application bytes and measurement seconds per trial. Use at least 60 seconds after warming up. |
| `trials` | Ten pairs in chronological order. Use one Python `random.Random(9369)` instance and call `sample("LQ", 2)` once per round. |

Each of the 20 trials has these fields.

- `round` (0 through 9), `side` (L or Q), `start` and `end` (Unix seconds). No overlap with another trial or the interval from canary start through rollback end.
- `completed`, `errors`, `verified_bytes`, `p50_us`, `p99_us`. Complete all jobs, verify all bytes and require zero errors. Record positive integer microseconds and keep all retries in job latency.
- `client` and `server` are objects with `cpu_us` (process user plus system CPU time in the window), `peak_rss_bytes`, `busy_ticks` and `total_ticks` (whole-machine counter deltas). Use equivalent sampling windows on both hosts. Exclude guest double-counting, idle and I/O wait from busy ticks.

The checker computes eight paired intervals for each application. The upper 95% bounds for P50 and P99 must be at most 0.95. CPU and host utilization upper bounds must be below one on both hosts. Peak RSS upper bounds must be at most 1.010 after rounding half up to three decimal places on each host.

### Saturated throughput

Archive a separate series of ten randomized pairs in `saturation.report`. Use the same ordering, applications, host identities and reference version as the fixed-load trials. A cycle contains both fixtures. In `saturation.json` record the common identifiers, `reference`, `warmup_seconds` (10), `seconds` (60), `workers` (16), `bytes_per_job` (one complete cycle) and `trials`. Each trial records `round`, `side`, `start`, `warm_end`, `end`, `drain_end`, `requests`, `warmup`, `completed`, `drained`, `errors` and `verified_bytes`. Include only verified cycles wholly inside the timed window in `completed` and `verified_bytes`. Retain every other attempt and require zero errors. Keep the hosts exclusive through drain.

Unmarked records use the standard throughput lower 95% bound of 1.05. For the designated 1.61 Gbit/s pair, both saturation records must also contain `capacity_profile` (`link-1610`) and `profile_declared_at` (positive Unix seconds before the first trial). Retain the original declaration and verify the network budget independently. Use `--capacity-profile link-1610` on the final release checker. It checks both declarations against the private reports and recomputes [the required intervals](../../docs/release-validation.md#two-host-capacity-profiles) from the trials. Preserve each declaration with its original attempt. Never relabel historical evidence.

Reaching 1.10 with both latency upper bounds at most 0.90 meets the additional 10% target if every required check passes. Keep all records private even if a check fails.

Run the regression tests with `python3 -B -m unittest discover -s tools/assurance`.

### Optional Linux sampler

On each synchronized host choose the PID of the long-lived application process for that side. Start both samplers before the same future Unix second `START`. Keep both processes alive through the final reading.

```sh
python3 -B tools/assurance/linux_sample.py --pid "$PID" --start "$START" --seconds 60
```

Check that both commands succeed and their `start` and `end` match the trial. Copy each output's `host` object into the trial's `client` or `server` field. Retain the original outputs privately. On failure keep the failed run for diagnosis and repeat the pair.

The sampler reads [process counters](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html) for one PID and [host CPU counters](https://man7.org/linux/man-pages/man5/proc_stat.5.html) every 100 ms. Process CPU excludes child processes. RSS is a sampled peak and can miss brief spikes. A missing or stopped process, changed process identity or CPU set, counter regression, interruption or timing error of 50 ms or more invalidates the observation.
