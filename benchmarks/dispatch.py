"""Analyze scheduled HTTP/3 samples. Diagnostic only, no performance verdict."""
import argparse
import json
import statistics
import struct
from collections import defaultdict
from pathlib import Path

SAMPLE = struct.Struct("<qqqq")  # load.Sample in internal/load/load.go


def analyze(data, count, rate):
    if count <= 0 or rate <= 0 or len(data) != count * SAMPLE.size:
        raise ValueError("require a complete fixed-rate binary sample file")
    wait, exchange, total = [], [], []
    # Workers append independently. Restore global order before verifying
    # that every planned slot is present exactly once.
    for i, (due, start, first, end) in enumerate(sorted(SAMPLE.iter_unpack(data))):
        if due != i * 1_000_000_000 // rate:
            raise ValueError("missing or duplicate scheduled slot")
        if start < due or end < start or (first and not start <= first <= end):
            raise ValueError("invalid request timestamps")
        wait.append(start - due)
        exchange.append(end - start)
        total.append(end - due)
    def quantile(values, p):
        return sorted(values)[(count * p + 99) // 100 - 1]

    # Calculate wait's share using the same requests in both sums. Marginal
    # p99s do not describe the same requests and must never be added together.
    threshold = quantile(total, 99)
    tail = [i for i, n in enumerate(total) if n >= threshold]
    elapsed = sum(total[i] for i in tail)
    result = {"tail_wait_pct": 100 * sum(wait[i] for i in tail) / elapsed if elapsed else 0,
              "late_slot_pct": 100 * sum(n * rate >= 1_000_000_000 for n in wait) / count}
    for label, values in (("dispatch", wait), ("exchange", exchange), ("total", total)):
        for p in (50, 99):
            result[f"{label}_p{p}_us"] = quantile(values, p) / 1000
    return result


def collect(root):
    if (root / "interrupted.json").exists():
        raise ValueError("interrupted run")
    meta = json.loads((root / "environment.json").read_text())
    args = meta["args"]
    if not args["samples"] or args["cases"] != ["rpc"] or not args["split"] or args["rate"] <= 0:
        raise ValueError("use --split --cases rpc --samples and a positive --rate")
    rows = [json.loads(line) for line in (root / "trials.jsonl").read_text().splitlines()]
    expected = {(n, s) for n in range(args["rounds"]) for s in "LQ"}
    results = []
    for row in rows:
        n, side = row["round"], row["side"]
        if (n, side) not in expected or row["exit"] or row["timing_interrupted"]:
            raise ValueError("invalid trial")
        expected.remove((n, side))
        client = args["fixed_client"] or side
        server = args["fixed_server"] or side
        if (row["client"], row["server"]) != (client, server):
            raise ValueError("wrong endpoints")
        if int(row["completed"]) != int(row["n"]) or int(row["rate"]) != args["rate"]:
            raise ValueError("incomplete scheduled load")
        values = analyze((root / f"{n}-rpc-{side}.bin").read_bytes(), int(row["n"]), args["rate"])
        results.append((client + server, values))
    if expected:
        raise ValueError("missing trials")
    return meta, results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directories", type=Path, nargs="+")
    opts = parser.parse_args()
    groups = defaultdict(list)
    configurations = set()
    for root in opts.directories:
        meta, values = collect(root)
        args = {k: v for k, v in meta["args"].items() if k not in ("output", "fixed_client", "fixed_server")}
        configurations.add((meta["source"], meta["toolchain"], tuple(meta["machine"]), json.dumps(args, sort_keys=True)))
        for endpoints, row in values:
            groups[endpoints].append(row)
    if len(configurations) != 1:
        parser.error("inconsistent host, build or load settings")
    for endpoints, rows in sorted(groups.items()):
        summary = {k: round(statistics.median(v[k] for v in rows), 2) for k in rows[0]}
        clock = "timerfd" if meta["args"].get("timerfd") else "go"
        print(json.dumps(dict(clock=clock, endpoints=endpoints, trials=len(rows), **summary)))


if __name__ == "__main__":
    main()
