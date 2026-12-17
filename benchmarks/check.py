"""Audit the paired local evidence without converting pilot runs to passes."""
import argparse
import csv
import json
import sys
from pathlib import Path

from compare import intervals, number


def rising_lag(row, count):
    # Flag sustained dispatch drift only if both the fitted increase and
    # the last-quarter minus first-quarter mean exceed one millisecond.
    return (float(row["lag_slope_ns_req"]) * count > 1e6
            and float(row["lag_change_ns"]) > 1e6)


def audit(root):
    if (root / "interrupted.json").exists():
        raise ValueError("interrupted measurement, see interrupted.json")
    meta = json.loads((root / "environment.json").read_text())
    args = meta["args"]
    rows = [json.loads(line) for line in (root / "trials.jsonl").read_text().splitlines()]
    missing = set()
    failed = set()
    if args["warm_seconds"] < 10 or args["seconds"] < 60:
        missing.add("short warm-up or measurement")
    if args["rounds"] < 10:
        missing.add("fewer than 10 paired rounds")
    if args.get("fixed_client") or args.get("fixed_server"):
        missing.add("fixed endpoint diagnostic")
    if args.get("timerfd"):
        missing.add("timerfd diagnostic")
    if args["counters"]:
        missing.add("instrumented run")
    expected = {(name, i, side) for name in args["cases"] for i in range(args["rounds"]) for side in "LQ"}
    observed = {(r["case"], r["round"], r["side"]) for r in rows}
    if observed != expected or len(rows) != len(expected):
        raise ValueError("missing or duplicate trials")
    counts = {}
    fixed = bool(args["rate"])
    for r in rows:
        case = r["case"]
        if r["exit"] or "elapsed" not in r:
            raise ValueError(f"failed trial in {case}")
        if number(r["elapsed"]) < 60e6:
            missing.add("measurement shorter than 60 seconds")
        if args.get("split") and not {"client_rss", "server_rss", "server_cpu_s"} <= r.keys():
            raise ValueError("missing endpoint measurements")
        if "addresses" in r and int(r["addresses"]) != args.get("connections", 1):
            raise ValueError("unexpected connection count")
        if "min_completed" in r and int(r["min_completed"]) == 0:
            failed.add(f"{case} active connection starved")
        target = args.get("background_mbps", 0)
        if target and not 0.95 <= float(r["background_mbps"]) / target <= 1.05:
            missing.add(f"{case} background bandwidth outside 5% tolerance")
        if "mbps" in r:
            continue
        completed = int(r.get("completed", r["n"]))
        key = (case, r["side"])
        counts[key] = counts.get(key, 0) + completed
        if fixed:
            if completed != int(r["n"]):
                failed.add(f"{case} incomplete load")
            if rising_lag(r, completed):
                missing.add(f"{case} inspect rising dispatch lag")
            if float(r["req/s"]) < args["rate"] * .9999:
                missing.add(f"{case} delivered rate below target")
        if args.get("histograms"):
            with (root / f'{r["round"]}-{case}-{r["side"]}.csv').open() as f:
                total = sum(int(x["count"]) for x in csv.DictReader(f))
            if total != completed:
                raise ValueError("incorrect histogram sample count")
        elif not args["samples"]:
            missing.add("no latency distribution")
        if args["samples"] and (root / f'{r["round"]}-{case}-{r["side"]}.bin').stat().st_size != 32 * completed:
            raise ValueError("truncated sample data")
    if any(n < 100000 for n in counts.values()):
        missing.add("fewer than 100000 requests per implementation")
    for case, metric, left, right, ratio, lo, hi in intervals(rows, args["seed"]):
        if metric in ("req/s", "mbps") and not fixed:
            if lo < .95:
                failed.add(f"{case} {metric} lower bound {lo:.4f} < 0.95")
        if metric in ("p50", "p99") and fixed and hi > 1.05:
            failed.add(f"{case} {metric} upper bound {hi:.4f} > 1.05")
        if metric in ("cpu_unit", "rss"):
            print(f"  {case} {metric} L/Q {ratio:.3f} [{lo:.3f}, {hi:.3f}]")
    return missing, failed


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directories", type=Path, nargs="+")
    args = parser.parse_args()
    ok = True
    for root in args.directories:
        print(root)
        try:
            missing, failed = audit(root)
        except (OSError, ValueError, KeyError, ZeroDivisionError) as exc:
            print("  INVALID", exc)
            ok = False
            continue
        for msg in sorted(missing):
            print("  INCOMPLETE", msg)
        for msg in sorted(failed):
            print("  BELOW TARGET", msg)
        if missing or failed:
            ok = False
        else:
            print("  Local interval checks passed for the supplied load only")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
