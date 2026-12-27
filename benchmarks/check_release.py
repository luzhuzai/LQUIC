"""Verify one v1.0.0 candidate offline, including the two-host application comparisons."""
import argparse
from contextlib import redirect_stdout
import json
from pathlib import Path
import random
import subprocess
import sys
import tarfile

from check import audit
from check_matrix import source_digest, validate_matrix
from compare import RSS_LIMIT, RSS_METRICS, paired_interval, rss_upper

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.assurance import check as evidence

SEED = 9369
CONTEXT = "application version os client_host server_host"
REFERENCE = "github.com/quic-go/quic-go v0.66.0"
LATENCY_LIMIT = 0.95
THROUGHPUT_MINIMUM = 1.05
STANDARD = "standard"
LINK_1610 = "link-1610"
CAPACITY_PROFILES = (STANDARD, LINK_1610)
LINK_BPS = 1_610_000_000  # Decimal bits per second, fixed before collecting trials.
GOODPUT_MIN_BPS = LINK_BPS * 94 // 100
REFERENCE_MIN_BPS = LINK_BPS * 90 // 100
BUSINESS = CONTEXT + " reference jobs verified_bytes seconds trials"
SATURATION = CONTEXT + " reference warmup_seconds seconds workers bytes_per_job trials"
DECLARATION = "capacity_profile profile_declared_at"


def measurements(row):
    """A fixed schedule makes end-to-end latencies and host busy fractions comparable."""
    evidence.fields(row, "round side start end completed errors verified_bytes p50_us p99_us client server")
    done = evidence.count(row, "completed", 1)
    evidence.require(evidence.count(row, "errors") == 0, "application trial had errors")
    metrics = {p: evidence.count(row, p, 1) for p in ("p50_us", "p99_us")}
    evidence.require(metrics["p50_us"] <= metrics["p99_us"], "invalid application latency")
    for host in ("client", "server"):
        sample = row[host]
        evidence.fields(sample, "cpu_us peak_rss_bytes busy_ticks total_ticks")
        busy = evidence.count(sample, "busy_ticks", 1)
        ticks = evidence.count(sample, "total_ticks", 1)
        evidence.require(busy <= ticks, "invalid machine CPU counters")
        metrics[host + "_busy"] = busy / ticks
        metrics[host + "_cpu_us_per_job"] = evidence.count(sample, "cpu_us", 1) / done
        metrics[host + "_rss"] = evidence.count(sample, "peak_rss_bytes", 1)
    return metrics


def ordered_trials(record, canary):
    for key in CONTEXT.split():
        evidence.require(record[key] == canary[key], "application or Linux host mismatch")
    evidence.require(record["reference"] == REFERENCE, "wrong reference")
    rows = record["trials"]
    evidence.require(type(rows) is list and len(rows) == 20, "expected ten application pairs")
    order = random.Random(SEED)
    for i in range(10):
        for offset, side in enumerate(order.sample("LQ", 2)):
            trial = rows[2*i + offset]
            evidence.require(type(trial) is dict and "round" in trial and
                             evidence.count(trial, "round") == i and trial.get("side") == side,
                             "wrong application trial order")
            yield side, trial


def intervals(series):
    rng = random.Random(SEED)
    results = {}
    for key in series["L"][0]:
        left, right = ([m[key] for m in series[side]] for side in "LQ")
        _, _, ratio, lo, hi = paired_interval(left, right, rng)
        results[key] = dict(ratio=ratio, lower95=lo, upper95=hi)
    return results


def application_intervals(record, canary):
    """Recompute all eight paired fixed-load ratios, including historical runs."""
    jobs = evidence.count(record, "jobs", 1)
    size = evidence.count(record, "verified_bytes", 1)
    duration = evidence.count(record, "seconds", 60)
    series = {"L": [], "Q": []}
    last = 0
    for side, trial in ordered_trials(record, canary):
        values = measurements(trial)
        end = evidence.window(trial)
        start = trial["start"]
        evidence.require(start >= last and end - start == duration, "overlap or duration mismatch")
        evidence.require(end <= canary["start"] or start >= canary["rollback"]["end"],
                         "application trial overlaps the canary or rollback")
        last = end
        evidence.require(trial["completed"] == jobs and evidence.count(trial, "verified_bytes") == size,
                         "incomplete application workload")
        series[side].append(values)
    return intervals(series)


def saturation_intervals(record, canary):
    """Only complete two-item downloads wholly inside the timed window earn credit."""
    profile = record.get("capacity_profile", STANDARD)
    evidence.require(profile in CAPACITY_PROFILES, "unknown capacity profile")
    declared = None
    if profile == LINK_1610:
        evidence.require("profile_declared_at" in record, "missing capacity profile declaration")
        declared = evidence.count(record, "profile_declared_at", 1)
    warm = evidence.count(record, "warmup_seconds")
    duration = evidence.count(record, "seconds")
    workers = evidence.count(record, "workers")
    evidence.require((warm, duration, workers) == (evidence.WARMUP_SECONDS, 60, 16),
                     "wrong saturation schedule or concurrency")
    size = evidence.count(record, "bytes_per_job", 1)
    series = {"L": [], "Q": []}
    last = 0
    for side, trial in ordered_trials(record, canary):
        evidence.fields(trial, "round side start warm_end end drain_end requests completed warmup drained errors verified_bytes")
        end = evidence.window(trial)
        start = trial["start"]
        measurement = evidence.count(trial, "warm_end")
        if declared is not None:
            evidence.require(declared < start, "capacity profile must be declared before saturation")
        evidence.require(start >= last and measurement == start + warm and end == measurement + duration,
                         "saturation overlap or duration mismatch")
        # Count only completed in-window cycles, but reserve both hosts
        # until outstanding downloads have finished.
        last = evidence.window(dict(start=start, end=trial["drain_end"]))
        evidence.require(last >= end, "drain ends before the measurement")
        evidence.disjoint([evidence.canary_window(canary), (start, last)])
        completed = evidence.count(trial, "completed", 1)
        warmup = evidence.count(trial, "warmup", 1)
        drained = evidence.count(trial, "drained")
        evidence.require(evidence.count(trial, "errors") == 0 and drained <= workers and
                         evidence.count(trial, "requests") == warmup + completed + drained and
                         evidence.count(trial, "verified_bytes") == completed * size,
                         "incomplete saturation workload")
        # Both sides ran exactly 60 seconds. Dividing integer counts only
        # once avoids rounding an exact threshold below the required ratio.
        series[side].append({"throughput": completed})
    result = intervals(series)
    if profile == LINK_1610:
        result["throughput"].update(capacity_profile=profile, **goodput_intervals(record))
    return result


def goodput_intervals(record):
    """Compute absolute bit rates from validated trials, preserving the paired resampling order."""
    rates = {}
    for side, name in (("L", "lquic_bps"), ("Q", "quic_go_bps")):
        bits = [r["verified_bytes"] * 8 for r in record["trials"] if r["side"] == side]
        duration = [record["seconds"]] * len(bits)
        _, _, median, lo, hi = paired_interval(bits, duration, random.Random(SEED))
        rates[name] = dict(median=median, lower95=lo, upper95=hi)
    return rates


def capacity_passes(bounds, target):
    profile = bounds.get("capacity_profile", STANDARD)
    evidence.require(profile in CAPACITY_PROFILES, "unknown capacity profile")
    if profile == STANDARD:
        return bounds["lower95"] >= (1.10 if target else THROUGHPUT_MINIMUM)
    left, right = bounds["lquic_bps"], bounds["quic_go_bps"]
    # A weak reference or an incompatible link cannot qualify this comparison.
    return (left["lower95"] >= GOODPUT_MIN_BPS and right["lower95"] >= REFERENCE_MIN_BPS
            and max(left["median"], right["median"]) <= LINK_BPS
            and bounds["ratio"] >= 1 and bounds["lower95"] >= (1.10 if target else 0.99))


def failed_metrics(results, *, target=False):
    """The optional 10% performance target never changes release eligibility."""
    latency = 0.90 if target else LATENCY_LIMIT
    failed = []
    for name, bounds in results.items():
        if name == "throughput":
            passed = capacity_passes(bounds, target)
        elif name in ("p50_us", "p99_us"):
            passed = bounds["upper95"] <= latency
        elif name in RSS_METRICS:
            passed = rss_upper(bounds["upper95"]) <= RSS_LIMIT
        else:
            passed = bounds["upper95"] < 1
        if not passed:
            failed.append(name)
    return failed


def check_application(directory, sha, canary):
    """Check one fixed-load comparison for diagnostics, without approving a release."""
    with evidence.directory_fd(directory) as fd:
        record = evidence.record(fd, "business", sha, BUSINESS)
    results = application_intervals(record, canary)
    failed = failed_metrics(results)
    if failed:
        raise evidence.Invalid("application upper bound failed for " + ", ".join(failed))
    return results


def check_link_report(raw, saturation, capacity):
    """Reject a relabeled envelope or a summary inconsistent with its measured series."""
    report = json.loads(raw, object_pairs_hook=evidence.unique)
    record = {k: v for k, v in saturation.items() if k != "report_sha256"}
    evidence.require(type(report) is dict and report.get("record") == record,
                     "capacity declaration or trials differ from saturation report")
    evidence.require("failure" not in report and report.get("intervals") == capacity and
                     report.get("failed_metrics") == failed_metrics(capacity) and
                     report.get("target_10pct_met") is (not failed_metrics(capacity, target=True)),
                     "inconsistent fixed-link capacity summary")


def check_projects(directory, sha, canaries, capacity_profile=STANDARD):
    evidence.require(capacity_profile in CAPACITY_PROFILES, "unknown capacity profile")
    evidence.require(canaries.keys() == evidence.APPLICATIONS.keys(), "missing private application")
    # Untagged historical records can only use the original stricter comparison.
    fields = SATURATION if capacity_profile == STANDARD else SATURATION + " " + DECLARATION
    windows = [evidence.canary_window(c) for c in canaries.values()]
    results = {}
    with evidence.directory_fd(directory) as root:
        for name, canary in canaries.items():
            with evidence.directory_fd(name, root) as fd:
                business = evidence.record(fd, "business", sha, BUSINESS)
                saturation, raw = evidence.record_with_report(fd, "saturation", sha, fields)
            evidence.require(saturation.get("capacity_profile", STANDARD) == capacity_profile,
                             "unexpected capacity profile for " + name)
            matched = application_intervals(business, canary)
            capacity = saturation_intervals(saturation, canary)
            if capacity_profile == LINK_1610:
                check_link_report(raw, saturation, capacity)
            evidence.require(business["jobs"] % 2 == 0 and
                             business["verified_bytes"] == business["jobs"] // 2 * saturation["bytes_per_job"],
                             "different fixed-load and saturation payloads")
            windows.extend((r["start"] - evidence.WARMUP_SECONDS, r["end"]) for r in business["trials"])
            windows.extend((r["start"], r["drain_end"]) for r in saturation["trials"])
            results[name] = {**matched, **capacity}
            failed = failed_metrics(results[name])
            evidence.require(not failed, name + " failed paired bounds for " + ", ".join(failed))
    evidence.disjoint(windows)
    return results


def verify(directory, matrix, scale, sha, capacity_profile=STANDARD):
    canaries = evidence.verify(directory, sha)
    baseline = subprocess.check_output(["git", "rev-parse", "--verify", "refs/tags/v0.4.0^{commit}"],
                                       cwd=ROOT, text=True).strip()
    evidence.require(all(c["previous"] == baseline for c in canaries.values()),
                     "control must be the published v0.4.0 build")
    results = check_projects(directory, sha, canaries, capacity_profile)
    roots = sorted(p.parent for p in matrix.rglob("environment.json"))
    validate_matrix(roots, sha, source_digest(sha))
    with redirect_stdout(sys.stderr):
        for root in roots:
            missing, failed = audit(root)
            if missing or failed:
                raise evidence.Invalid("paired comparison failed: " + ", ".join(sorted(missing | failed)))
    subprocess.run([sys.executable, "-B", str(ROOT / "experiments/scale/verify.py"), "paired",
                    str(scale), "--revision", sha, "--workers", "16", "--packet-workers", "4"],
                   check=True, stdout=sys.stderr)
    return results


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--private", type=Path, required=True, help="directory outside the checkout")
    p.add_argument("--matrix", type=Path, required=True, help="five unpacked performance artifacts")
    p.add_argument("--scale", type=Path, required=True, help="extracted formal 10,000-connection results")
    p.add_argument("--sha", required=True, help="full candidate commit")
    p.add_argument("--capacity-profile", choices=CAPACITY_PROFILES, default=STANDARD,
                   help="predeclared two-host capacity profile shared by both applications")
    args = p.parse_args()
    try:
        results = verify(args.private, args.matrix, args.scale, args.sha, args.capacity_profile)
    except evidence.Invalid as exc:
        p.error(str(exc))
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, subprocess.CalledProcessError,
            tarfile.TarError, RecursionError):
        p.error("invalid evidence, failed scale comparison or missing Git revision")
    target = {name: not failed_metrics(metrics, target=True) for name, metrics in results.items()}
    print(json.dumps(dict(milestone="v1.0.0", sha=args.sha, capacity_profile=args.capacity_profile,
                          business=results, target_10_percent=target,
                          records_consistent=True, human_review_required=True)))


if __name__ == "__main__":
    main()
