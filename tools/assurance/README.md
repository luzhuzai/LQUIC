# Private release evidence

Run this offline check on a restricted directory outside the checkout. Keep reports and traffic records out of Git, public logs and Actions artifacts. Use Python 3.9+ on Linux or macOS.

```sh
sha=$(git rev-parse HEAD)
python3 -B tools/assurance/check.py "$PRIVATE_DIR" --sha "$sha" --milestone v0.5.0
# For a stable candidate, resolve the reviewed baseline independently.
base=$(git rev-parse --verify "$SUPPORTED_TAG^{commit}")
parent=$(git rev-parse "$sha^")
python3 -B tools/assurance/check.py "$PRIVATE_DIR" --sha "$sha" --milestone v1.0.0 \
  --api-baseline "$base" --parent "$parent"
```

Exit zero means the supplied records are internally consistent. The JSON summary includes the unresolved finding count and always requires human review. Independently verify provenance, reviewer independence, each finding's disposition, rollout authorization, service limits, observation duration and recovery against the original data. A matching digest alone cannot authenticate a report. Retain [all earlier release checks](../../docs/release-validation.md), including the paired quic-go comparison.

## Record format

For each row supply `NAME.json` (one UTF-8 object up to 64 KiB) and `NAME.report` (a nonempty private report up to 16 MiB, or up to 64 KiB for the API summary). Use regular files. Each object contains exactly `sha` (the candidate) and `report_sha256` (lowercase hex digest of the report bytes) plus the fields below. Use full lowercase 40-character Git IDs and nonempty strings for names or private record references.

| Name | Additional fields |
| --- | --- |
| review | `reviewer`, `scope`, `independent` (true), `unresolved` (count), `retest` (`passed` or `not_required`). Retain scope, findings and retest rationale in the report. |
| canary | Deployment fields, `cohort`, `previous` (baseline SHA), `eligible`, `control` (baseline sample) and `rollback`. The two samples must cover all eligible requests in the same window. |
| production (v1 only) | Deployment fields for sustained production traffic and `drill` containing `previous`, `start`, `end`, `candidate` and `rollback`. The upgrade and rollback exercise may run in an approved separate environment. |
| maintenance (v1 only) | `maintainer`, `security_owner`, `support_policy`. Document supported releases, patch handling, migration instructions and escalation contacts in the report. |
| api (v1 only) | `reviewer`. Save the successful comparison output described below as `api.report`. |

- Deployment fields are `owner` (rollback authority), `authorization` (approval reference), `objectives_met` (true), `start`, `end` and `candidate` (candidate sample). Attach the approved thresholds and monitoring results to the corresponding report.
- A sample contains `sha`, `requests`, `completed`, `errors`, `p50_us` and `p99_us`. Count requests and completions over the same cohort. Errors may include completed responses. Compute latency over completed requests in microseconds.
- A rollback contains `start`, `end`, `candidate_requests` (zero) and `restored` (baseline sample) observed after the change back to the previous build.
- Use unsigned integer counts and latencies. Windows use whole Unix seconds with inclusive start and exclusive end. Each sample must include completed traffic.

## API report

For each distinct reviewed baseline and parent, capture one `Comparing BASE with SHA` line with full IDs, followed immediately by the unmodified summary from `GOWORK=off go -C tools/apicheck run -mod=readonly . BASE SHA`. This matches the [API workflow](../../.github/workflows/api.yml) format. Include each pair once per report. Retain the separate CI runs for all supported toolchains and inspect downstream compatibility before making a stability commitment.

Run the regression tests with `python3 -B -m unittest discover -s tools/assurance`.
