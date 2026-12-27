"""Audit the paired local evidence without converting pilot runs to passes."""
import argparse
import csv
import json
import math
import sys
from pathlib import Path

from compare import CASES, RSS_LIMIT, RSS_METRICS, endpoint_metrics, intervals, number, rss_upper


LOAD_METRICS = ("client_cpu_unit", "server_cpu_unit", "cpu_unit", *RSS_METRICS)


def validate_load(row):
    """Verify the summaries against the measured endpoints before pairing."""
    try:
        computed = endpoint_metrics(row)
        if (float(row["cpu_s"]) != float(row["client_cpu_s"])
                or not math.isclose(float(row["cpu_unit"]), computed["cpu_unit"], rel_tol=1e-12)
                or row["rss"] != computed["rss"]):
            raise ValueError("aggregate or client measurements disagree")
        if "output" in row:
            if not isinstance(row["output"], str):
                raise ValueError("malformed captured output")
            raw = dict(field.split("=", 1) for field in row["output"].split() if "=" in field)
            units = ("n", "body", "directions") if "mbps" in row else ("completed",)
            for field in ("cpu_s", "server_cpu_s", "client_rss", "server_rss", *units):
                if raw[field] != str(row[field]):
                    raise ValueError(f"{field} disagrees with captured output")
    except (KeyError, TypeError, ValueError, ArithmeticError) as exc:
        raise ValueError(f"invalid endpoint measurements in {row['case']} "
                         f"round {row['round']} {row['side']}: {exc}") from exc


def rising_lag(row, count):
    # Flag sustained dispatch drift only if both the fitted increase and
    # the last-quarter minus first-quarter mean exceed one millisecond.
    slope, change = float(row["lag_slope_ns_req"]), float(row["lag_change_ns"])
    if not math.isfinite(slope) or not math.isfinite(change):
        raise ValueError("invalid dispatch lag")
    return slope * count > 1e6 and change > 1e6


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
    split = args.get("split") is True
    if not split:
        missing.add("separate client and server processes required")
    expected = {(name, i, side) for name in args["cases"] for i in range(args["rounds"]) for side in "LQ"}
    observed = {(r["case"], r["round"], r["side"]) for r in rows}
    if observed != expected or len(rows) != len(expected):
        raise ValueError("missing or duplicate trials")
    counts = {}
    fixed = bool(args["rate"])
    required = set()
    for case in args["cases"]:
        throughput = "mbps" if CASES[case][0] == "bulk" else "req/s"
        speed = ("p50", "p99") if fixed else (throughput,)
        required.update((case, metric) for metric in (*speed, *LOAD_METRICS))
    for r in rows:
        case = r["case"]
        if r["exit"] or "elapsed" not in r:
            raise ValueError(f"failed trial in {case}")
        elapsed = number(r["elapsed"])
        if not math.isfinite(elapsed):
            raise ValueError("invalid elapsed time")
        if elapsed < 60e6:
            missing.add("measurement shorter than 60 seconds")
        if split:
            validate_load(r)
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
    if not split:
        return missing, failed
    for case, metric, _, _, ratio, lo, hi in intervals(rows, args["seed"]):
        if (case, metric) not in required:
            continue
        required.remove((case, metric))
        if not all(math.isfinite(value) and value > 0 for value in (ratio, lo, hi)):
            raise ValueError(f"invalid interval for {case} {metric}")
        print(f"  {case} {metric} L/Q {ratio:.6f} [{lo:.6f}, {hi:.6f}]")
        if metric in ("req/s", "mbps"):
            if lo <= 1:
                failed.add(f"{case} {metric} lower bound {lo:.6f} <= 1")
        elif metric in RSS_METRICS:
            rounded = rss_upper(hi)
            print(f"    RSS upper bound {hi!r} rounds to {rounded} (limit {RSS_LIMIT})")
            if rounded > RSS_LIMIT:
                failed.add(f"{case} {metric} rounded upper bound {rounded} > {RSS_LIMIT}")
        elif hi >= 1:
            failed.add(f"{case} {metric} upper bound {hi:.6f} >= 1")
    if required:
        raise ValueError(f"missing paired metrics: {sorted(required)}")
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
        except (OSError, ValueError, KeyError, TypeError, ArithmeticError) as exc:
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
