"""Recheck five archived release comparisons from a single Actions run."""
import argparse
import csv
import hashlib
import io
import json
import math
import random
import re
import subprocess
import tarfile
from pathlib import Path

from check import audit, validate_load
from compare import CASES, number

SCENARIOS = {("rpc", 0), ("h3", 0), ("raw", 0), ("rpc", 9000), ("h3", 480)}


def distribution(path, completed):
    counts, total, last = {}, 0, -1
    with path.open() as stream:
        for row in csv.DictReader(stream):
            upper, count = int(row["upper_us"]), int(row["count"])
            if count <= 0 or upper <= last:
                raise ValueError("invalid histogram buckets")
            total += count
            last = upper
            for p in (50, 99):
                if total * 100 >= completed * p:
                    counts.setdefault(f"p{p}", upper)
    if total != completed or completed <= 0:
        raise ValueError("wrong histogram count")
    return counts


def validate_trials(root, case, args):
    rate = args["rate"]
    _, size, workers, _ = CASES[case]
    rows = (root / "trials.jsonl").read_text().splitlines()
    rng = random.Random(args["seed"])
    order = [(i, side) for i in range(args["rounds"]) for side in rng.sample(["L", "Q"], 2)]
    if len(rows) != len(order):
        raise ValueError("incomplete trial pairs")
    for line, (i, side) in zip(rows, order):
        row = json.loads(line)
        if (row["case"], row["round"], row["side"], row["client"], row["server"]) != (case, i, side, side, side):
            raise ValueError("unexpected workload, trial order or peer")
        if int(row["body"]) != size or int(row["c"]) != workers or int(row.get("rate", 0)) != rate:
            raise ValueError("wrong payload, worker count or rate")
        if not row.get("output"):
            raise ValueError("missing captured endpoint output")
        validate_load(row)
        count = int(row["completed"])
        # HTTP/3 prints the initial count before the timed loop starts.
        # Only a scheduled trial has a fixed request count.
        if rate and (int(row["n"]) != count or count != rate * args["seconds"] + 1):
            raise ValueError("incorrect delivered request count")
        if row["timing_interrupted"] or "mbps" in row:
            raise ValueError("invalid timing or workload")
        seconds = number(row["elapsed"]) / 1e6
        if not math.isfinite(seconds) or seconds < args["seconds"] or not math.isclose(
                float(row["req/s"]), count / seconds, rel_tol=0, abs_tol=0.0051):
            raise ValueError("reported throughput disagrees with count and elapsed time")
        for metric, upper in distribution(root / f"{i}-{case}-{side}.csv", count).items():
            if not math.isclose(number(row[metric]), upper, rel_tol=0, abs_tol=1e-6):
                raise ValueError(f"{metric} disagrees with histogram")


def source_digest(sha):
    """Hash the tested Git tree without running code from the candidate."""
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("use the full tested commit")
    archive = subprocess.check_output(["git", "archive", "--format=tar", sha],
                                      cwd=Path(__file__).resolve().parent.parent)
    digest = hashlib.sha256()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tree:
        files = {Path(m.name): m for m in tree if m.isfile()
                 and Path(m.name).suffix in {".go", ".py", ".mod", ".sum"}}
        for path, member in sorted(files.items()):
            digest.update(path.as_posix().encode() + b"\0" + tree.extractfile(member).read())
    return digest.hexdigest()


def validate_matrix(roots, sha, expected_source=None):
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise ValueError("use the full tested commit")
    expected, builds = SCENARIOS.copy(), set()
    for root in roots:
        meta = json.loads((root / "environment.json").read_text())
        args = meta["args"]
        case, = args["cases"]
        scenario = (case, args["rate"])
        if scenario not in expected:
            raise ValueError("duplicate or unexpected comparison")
        expected.remove(scenario)
        if (meta["head"] != sha or not re.fullmatch("[0-9a-f]{64}", meta["source"])
                or meta["toolchain"] != "go version go1.27.5 linux/amd64"
                or "github.com/quic-go/quic-go v0.66.0" not in meta["modules"].splitlines()):
            raise ValueError("wrong revision, source hash, toolchain or reference")
        if expected_source is not None and meta["source"] != expected_source:
            raise ValueError("source digest differs from the Git tree")
        builds.add((meta["source"], meta["modules"]))
        required = dict(procs=2, rounds=10, seconds=60, warm_seconds=10, connections=1,
                        split=True, histograms=True, seed=9369, counters=False)
        if any(args[k] != v for k, v in required.items()) or any(args.get(k) for k in (
                "fixed_client", "fixed_server", "timerfd", "samples", "slow", "idle", "background_mbps", "match")):
            raise ValueError("wrong comparison settings")
        validate_trials(root, case, args)
    if expected or len(builds) != 1:
        raise ValueError("incomplete matrix or inconsistent source and dependencies")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("root", type=Path, help="directory containing the five unpacked artifacts")
    p.add_argument("--sha", required=True)
    p.add_argument("--check-source", action="store_true", help="rehash the commit in the local Git repository")
    opts = p.parse_args()
    roots = sorted(path.parent for path in opts.root.rglob("environment.json"))
    passed = True
    try:
        digest = source_digest(opts.sha) if opts.check_source else None
        validate_matrix(roots, opts.sha, digest)
        for root in roots:
            missing, failed = audit(root)
            print(root, sorted(missing | failed) or "passed")
            if missing or failed:
                passed = False
    except (OSError, subprocess.CalledProcessError, tarfile.TarError, KeyError, ValueError, TypeError, ArithmeticError) as exc:
        p.error(str(exc))
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
