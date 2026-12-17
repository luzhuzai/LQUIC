"""Closed-loop throughput checks for scale. Short runs never certify a release."""
import argparse
import json
import random
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
from compare import intervals


def main():
    p = argparse.ArgumentParser()
    p.add_argument("output", type=Path)
    p.add_argument("--binary", required=True)
    p.add_argument("--connections", type=int, default=4)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--seed", type=int, default=9369)
    p.add_argument("--formal", action="store_true", help="10 pairs, clean Linux checkout, 10s warm-up, 60s saturated")
    a = p.parse_args()
    if not 1 <= a.connections <= 10000 or not 1 <= a.workers <= 128:
        p.error("invalid connection or worker count")
    args = [a.binary, "-connections", str(a.connections), "-workers", str(a.workers)]
    preflight = json.loads(subprocess.check_output([*args, "-preflight"], text=True))
    revision = None
    if a.formal:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True,
                                           cwd=Path(__file__).resolve().parent).strip()
        if preflight["OS"] != "linux" or preflight.get("vcs.modified") != "false" or preflight.get("vcs.revision") != revision:
            raise SystemExit("formal measurements require a clean Linux build of this revision")
        args.extend(["-warm", "10s", "-duration", "60s", "-pause", "0"])
    a.output.mkdir(parents=True)
    (a.output / "environment.json").write_text(json.dumps(dict(vars(a), revision=revision), default=str))
    rows = []
    rng = random.Random(a.seed)
    with (a.output / "trials.jsonl").open("x") as log:
        for i in range(10 if a.formal else 1):
            for side in rng.sample("LQ", 2):
                cmd = [*args, "-impl", "lquic" if side == "L" else "quic-go"]
                path = a.output / f"{i}-{side}.jsonl"
                with path.open("x") as trial:
                    subprocess.run(cmd, stdout=trial, check=True, timeout=900)
                records = [json.loads(line) for line in path.read_text().splitlines()]
                meta = records[0]
                if records[-1]["Phase"] != "complete":
                    raise SystemExit(f"{path}: incomplete run")
                fields = ("OS", "Arch", "Go", "Procs", "vcs.modified", "vcs.revision")
                if any(meta.get(k) != preflight.get(k) for k in fields):
                    raise SystemExit(f"{path}: runtime or build changed")
                r = [rec for rec in records if rec["Phase"] == "measure"][-1]
                if r["Connections"] != a.connections or (a.formal and r["Elapsed"] < 60e9):
                    raise SystemExit(f"{path}: incomplete measurement")
                row = {"case": "scale", "side": side, "round": i, "exit": 0, "req/s": r["PerSecond"],
                       "p50": r["P50"] / 1000, "p99": r["P99"] / 1000, "rss": r["Usage"]["PeakRSS"]}
                rows.append(row)
                print(json.dumps(row), file=log, flush=True)
                print(i, side, row["req/s"], "verified echoes/s", flush=True)
    if not a.formal:
        print("Smoke only. No performance verdict.")
        return
    summary = {metric: dict(L=l, Q=q, ratio=ratio, lower95=lo, upper95=hi)
               for _, metric, l, q, ratio, lo, hi in intervals(rows, a.seed)}
    print(summary)
    (a.output / "summary.json").write_text(json.dumps(summary, indent=2))
    if summary["req/s"]["lower95"] < .95:
        raise SystemExit("paired throughput lower bound below 0.95")


if __name__ == "__main__":
    main()
