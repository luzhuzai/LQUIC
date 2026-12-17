"""Closed-loop throughput checks for scale. Short runs never certify a release."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from verify import check_preflight, check_target, row, schedule, settings, summarize


def run_trial(args, env, i, side, log):
    path = env["output"] / f"{i}-{side}.jsonl"
    cfg = settings(env, side)
    cmd = [*args, "-impl", cfg["Impl"]]
    if side == "L":
        cmd.extend(["-packet-workers", str(cfg["PacketWorkers"])])
    code = None
    try:
        with path.open("x") as trial, path.with_suffix(".stderr").open("x") as errors:
            code = subprocess.run(cmd, stdout=trial, stderr=errors, timeout=900).returncode
        if code:
            raise ValueError(f"process exited {code}")
        result = row(path.read_bytes(), env, i, side)
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, OverflowError) as exc:
        failed = {"case": "scale", "side": side, "round": i, "exit": code, "error": str(exc)}
        if path.exists():
            failed["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        print(json.dumps(failed), file=log, flush=True)
        raise SystemExit(f"{path}: {exc}; see raw results and stderr") from exc
    print(json.dumps(result), file=log, flush=True)
    print(i, side, result["req/s"], "verified echoes/s", flush=True)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("output", type=Path)
    p.add_argument("--binary", required=True)
    p.add_argument("--connections", type=int, default=4)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--packet-workers", type=int, default=0, help="LQUIC packet schedulers only")
    p.add_argument("--seed", type=int, default=9369)
    p.add_argument("--formal", action="store_true", help="10 pairs, clean Linux checkout, 10s warm-up, 60s saturated")
    a = p.parse_args()
    if not (1 <= a.connections <= 10000 and 1 <= a.workers <= 128 and 0 <= a.packet_workers <= 1024):
        p.error("invalid connection or worker count")
    args = [a.binary, "-connections", str(a.connections), "-workers", str(a.workers)]
    revision = None
    if a.formal:
        revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True,
                                           cwd=Path(__file__).resolve().parent).strip()
        args.extend(["-warm", "10s", "-duration", "60s", "-pause", "0"])
    preflight = json.loads(subprocess.check_output(
        [*args, "-packet-workers", str(a.packet_workers), "-preflight"], text=True))
    env = dict(vars(a), revision=revision, preflight=preflight)
    try:
        check_preflight(preflight, settings(env, "L", preflight=True), revision)
    except ValueError as exc:
        p.error(str(exc))
    a.output.mkdir(parents=True)
    (a.output / "environment.json").write_text(json.dumps(env, default=str, indent=2))
    with (a.output / "trials.jsonl").open("x") as log:
        rows = [run_trial(args, env, i, side, log) for i, side in schedule(a.seed, a.formal)]
    if not a.formal:
        print("Smoke only. No performance verdict.")
        return
    summary = summarize(rows, a.seed)
    print(summary)
    (a.output / "summary.json").write_text(json.dumps(summary, indent=2))
    try:
        check_target(summary)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
