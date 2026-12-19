"""Closed-loop throughput checks for scale. Short runs never certify a release."""
import argparse
import hashlib
import json
import subprocess
from pathlib import Path

from verify import (BOUNDED, ECHO_MODES, check_preflight, check_start, check_target, diagnostics,
                    row, schedule, settings, summarize)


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
        stderr = path.with_suffix(".stderr").read_bytes() if env.get("diagnose_retained") else b""
        result = row(path.read_bytes(), env, i, side, code, stderr)
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, OverflowError, AttributeError) as exc:
        failed = {"case": "scale", "side": side, "round": i, "exit": code, "error": str(exc),
                  "echo_mode": env["echo_mode"]}
        if path.exists():
            failed["sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        print(json.dumps(failed), file=log, flush=True)
        raise SystemExit(f"{path}: {exc}; see raw results and stderr") from exc
    print(json.dumps(result), file=log, flush=True)
    print(i, side, result["req/s"], "verified echoes/s", result.get("error", ""), flush=True)
    return result


def main():
    p = argparse.ArgumentParser()
    p.add_argument("output", type=Path)
    p.add_argument("--binary", required=True)
    p.add_argument("--connections", type=int, default=4)
    p.add_argument("--workers", type=int, default=4)
    p.add_argument("--echo-mode", choices=ECHO_MODES, default=BOUNDED,
                   help="per-connection-v1 is for smoke or diagnostic reproduction only")
    p.add_argument("--packet-workers", type=int, default=0, help="LQUIC packet schedulers only")
    p.add_argument("--seed", type=int, default=9369)
    p.add_argument("--formal", action="store_true", help="10 pairs, clean Linux checkout, 10s warm-up, 60s saturated")
    p.add_argument("--diagnose-retained", action="store_true",
                   help="collect all ten 10k pairs across retained heap failures, never certify")
    a = p.parse_args()
    if a.diagnose_retained and not (a.formal and a.connections == 10000):
        p.error("--diagnose-retained requires --formal --connections 10000")
    if a.formal and not a.diagnose_retained and a.echo_mode != BOUNDED:
        p.error("formal runs require bounded echo workers")
    if not (1 <= a.connections <= 10000 and 1 <= a.workers <= 128 and 0 <= a.packet_workers <= 1024):
        p.error("invalid connection or worker count")
    args = [a.binary, "-connections", str(a.connections), "-workers", str(a.workers), "-echo-mode", a.echo_mode]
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
        rows = []
        previous = None
        for i, side in schedule(a.seed, a.formal):
            trial = run_trial(args, env, i, side, log)
            if a.diagnose_retained:
                previous = check_start(trial, previous, preflight["Settings"])
            rows.append(trial)
    if not a.formal:
        print("Smoke only. No performance verdict.")
        return
    if a.diagnose_retained:
        report = diagnostics(rows, a.seed)
        (a.output / "diagnostics.json").write_text(json.dumps(report, indent=2))
        print(json.dumps(report))
        raise SystemExit("diagnostic only, no release verdict")
    summary = summarize(rows, a.seed)
    print(summary)
    (a.output / "summary.json").write_text(json.dumps(summary, indent=2))
    try:
        check_target(summary)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc


if __name__ == "__main__":
    main()
