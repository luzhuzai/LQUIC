"""Verify one v1.0.0 candidate offline, including the two-host application comparison."""
import argparse
from contextlib import redirect_stdout
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tarfile

from check import audit
from check_matrix import source_digest, validate_matrix
from compare import paired_interval

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.assurance import check as evidence

SEED = 9369
CONTEXT = "application version os client_host server_host"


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


def application_intervals(record, canary):
    for key in CONTEXT.split():
        evidence.require(record[key] == canary[key], "application or Linux host mismatch")
    evidence.require(record["reference"] == "github.com/quic-go/quic-go v0.66.0", "wrong reference")
    jobs = evidence.count(record, "jobs", 1)
    size = evidence.count(record, "verified_bytes", 1)
    duration = evidence.count(record, "seconds", 60)
    rows = record["trials"]
    evidence.require(type(rows) is list and len(rows) == 20, "expected ten application pairs")
    order = random.Random(SEED)
    series = {"L": [], "Q": []}
    last = 0
    for i in range(10):
        for offset, side in enumerate(order.sample("LQ", 2)):
            trial = rows[2*i + offset]
            values = measurements(trial)
            evidence.require(evidence.count(trial, "round") == i and trial["side"] == side,
                             "wrong application trial order")
            end = evidence.window(trial)
            start = trial["start"]
            evidence.require(start >= last and end - start == duration, "overlap or duration mismatch")
            evidence.require(end <= canary["start"] or start >= canary["rollback"]["end"],
                             "application trial overlaps the canary or rollback")
            last = end
            evidence.require(trial["completed"] == jobs and evidence.count(trial, "verified_bytes") == size,
                             "incomplete application workload")
            series[side].append(values)
    rng = random.Random(SEED)
    results = {}
    for key in series["L"][0]:
        left, right = ([m[key] for m in series[side]] for side in "LQ")
        _, _, ratio, lo, hi = paired_interval(left, right, rng)
        results[key] = dict(ratio=ratio, lower95=lo, upper95=hi)
    return results


def check_application(directory, sha, canary):
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
    try:
        record = evidence.record(fd, "business", sha,
                                 CONTEXT + " reference jobs verified_bytes seconds trials")
    finally:
        os.close(fd)
    results = application_intervals(record, canary)
    failed = [name for name, value in results.items() if value["upper95"] >= 1]
    if failed:
        raise evidence.Invalid("application upper bound at or above 1 for " + ", ".join(failed))
    return results


def verify(directory, matrix, scale, sha):
    canary = evidence.verify(directory, sha)
    baseline = subprocess.check_output(["git", "rev-parse", "--verify", "v0.4.0^{commit}"],
                                       cwd=ROOT, text=True).strip()
    evidence.require(canary["previous"] == baseline, "control must be the published v0.4.0 build")
    results = check_application(directory, sha, canary)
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
    args = p.parse_args()
    try:
        results = verify(args.private, args.matrix, args.scale, args.sha)
    except evidence.Invalid as exc:
        p.error(str(exc))
    except (OSError, ValueError, TypeError, KeyError, ArithmeticError, subprocess.CalledProcessError,
            tarfile.TarError, RecursionError):
        p.error("invalid evidence, failed scale comparison or missing Git revision")
    print(json.dumps(dict(milestone="v1.0.0", sha=args.sha, business=results,
                          records_consistent=True, human_review_required=True)))


if __name__ == "__main__":
    main()
