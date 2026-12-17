"""Measure one loopback workload at explicit capacity steps, then replay
the three latency loads. All subprocesses run serially with the same build
inputs. A pilot never qualifies as a release test.
"""
import argparse
import json
import math
import subprocess
import sys
from pathlib import Path

from check import audit, rising_lag
from compare import CASES, ROOT, number


def stable(row, target):
    count = int(row["completed"])
    return (not row["exit"] and count == int(row["n"]) and not rising_lag(row, count)
            and float(row["req/s"]) >= target * .9999
            and number(row["elapsed"]) >= (count - 1) * 1e6 / target)


def capacities(steps):
    result = {}
    for side in "LQ":
        previous = None
        stopped = False
        for rate, rows in steps:
            trials = [r for r in rows if r["side"] == side]
            if not trials:
                raise ValueError("missing side")
            if all(stable(r, rate) for r in trials):
                if stopped:
                    raise ValueError(f"{side} nonmonotonic curve, inspect dispatch delays")
                previous = rate
            else:
                stopped = True
        if not previous or not stopped:
            raise ValueError(f"extend steps to bracket stable capacity for {side}")
        result[side] = previous
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--case", required=True, choices=[c for c in CASES if CASES[c][0] != "bulk"])
    p.add_argument("--rates", nargs="+", type=int, required=True)
    p.add_argument("--procs", type=int, default=4)
    p.add_argument("--concurrency", type=int)
    p.add_argument("--match", action="store_true")
    p.add_argument("--pilot-seconds", type=int, help="override diagnostic duration")
    p.add_argument("--pilot", action="store_true", help="one short diagnostic pair per step")
    args = p.parse_args()
    if len(args.rates) < 2 or min(args.rates) < 1 or sorted(set(args.rates)) != args.rates:
        p.error("supply at least two strictly increasing positive arrival rates")
    if args.pilot_seconds is not None and (not args.pilot or args.pilot_seconds <= 0):
        p.error("--pilot-seconds requires --pilot and a positive duration")
    out = args.output.resolve()
    out.mkdir(parents=True)
    rounds, warm, seconds = (1, 1, args.pilot_seconds or 3) if args.pilot else (10, 10, 60)
    builds = set()

    def measure(phase, rate):
        path = out / f"{phase}-{rate}"
        duration = seconds if args.pilot else max(seconds, math.ceil(100000 / rounds / rate))
        cmd = [sys.executable, "-B", str(ROOT / "compare.py"), str(path), "--cases", args.case,
               "--split", "--histograms", "--procs", str(args.procs), "--rate", str(rate),
               "--rounds", str(rounds), "--warm-seconds", str(warm), "--seconds", str(duration)]
        if args.match:
            cmd.append("--match")
        if args.concurrency:
            cmd += ["--concurrency", str(args.concurrency)]
        subprocess.run(cmd, check=True)
        meta = json.loads((path / "environment.json").read_text())
        builds.add((meta["source"], meta["toolchain"], meta["modules"]))
        if len(builds) != 1:
            raise ValueError("sources changed during curve measurement")
        rows = [json.loads(line) for line in (path / "trials.jsonl").read_text().splitlines()]
        return path, rows

    steps = []
    for rate in args.rates:
        _, rows = measure("step", rate)
        steps.append((rate, rows))
    try:
        capacity = capacities(steps)
    except ValueError as exc:
        (out / "curve.json").write_text(json.dumps(dict(pilot=args.pilot, incomplete=str(exc)), indent=2))
        print(exc, file=sys.stderr)
        return 1
    report = dict(pilot=args.pilot, stable_grid=capacity, loads={})
    summary = out / "curve.json"
    summary.write_text(json.dumps(report, indent=2))
    for percent in (30, 60, 85):
        rate = max(1, min(capacity.values()) * percent // 100)
        path, rows = measure(f"load{percent}", rate)
        missing, failed = audit(path)
        if not all(stable(row, rate) for row in rows):
            missing.add("unstable replay")
        report["loads"][percent] = dict(rate=rate, incomplete=sorted(missing), failed=sorted(failed))
        summary.write_text(json.dumps(report, indent=2))
    print(summary.read_text())
    return int(any(r["incomplete"] or r["failed"] for r in report["loads"].values()))


if __name__ == "__main__":
    sys.exit(main())
