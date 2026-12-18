"""Run one paired two-host upload scenario. A smoke run never certifies a release."""
import argparse
import ipaddress
import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

from evidence import CONTROLLERS, auto_summary, impairment, require_int, transfer

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
from compare import intervals, timing_interrupted


def check(row, revision, smoke, *, interop=False):
    receiver = opposite(row["side"]) if interop else row["side"]
    transfer(row, row["side"], receiver, row["cc"], row["version"])
    impairment(row, row["delay_ms"], row["loss"], smoke)
    if any(row[side].get("BulkReceive", False) is not False for side in ("Server", "Client")):
        raise ValueError("non-default receiver configuration")
    if row["timing_interrupted"]:
        raise ValueError("suspend or wall clock discontinuity")
    if smoke:
        return
    if row["Elapsed"] < 60_000_000_000 or row["WarmElapsed"] < 10_000_000_000:
        raise ValueError("short measurement")
    check_linux_hosts(row, revision)


def check_linux_hosts(row, revision):
    for m in (row["Client"], row["Server"]):
        require_int(m["Procs"], 1)
        if (m["OS"] != "linux" or not m["Arch"] or not m["Go"]
                or not re.fullmatch(r"[0-9a-f]{64}", m["BootHash"])
                or m["Dirty"] is not False or not revision or m["Revision"] != revision):
            raise ValueError("both binaries must be clean builds of this commit on Linux")
    if row["Client"]["BootHash"] == row["Server"]["BootHash"]:
        raise ValueError("same Linux kernel on both ends")


def opposite(side):
    return {"L": "Q", "Q": "L"}[side]


def add_options(p, *, delay_ms=0, loss=0.0):
    """Shared endpoint settings for a single case and the network matrix."""
    p.add_argument("out", type=Path)
    p.add_argument("--binary", default="./netprobe")
    p.add_argument("--host", required=True, type=ipaddress.ip_address)
    p.add_argument("--port", type=int, default=4433, help="LQUIC port. quic-go uses the next port.")
    p.add_argument("--name", required=True, help="TLS name on the certificate")
    p.add_argument("--cert", required=True, help="PEM trust anchor")
    p.add_argument("--delay-ms", type=int, default=delay_ms)
    p.add_argument("--loss", type=float, default=loss, help="upstream loss fraction")
    p.add_argument("--seed", type=int, default=9369)
    p.add_argument("--smoke", action="store_true")


def prepare(p, a):
    a.host = getattr(a.host, "ipv4_mapped", None) or a.host
    if a.host.is_loopback and not a.smoke:
        p.error("loopback is only allowed for --smoke")
    if not (0 <= a.delay_ms <= 1000 and 0 <= a.loss < 1 and 1 <= a.port < 65535):
        p.error("invalid network settings")
    folder = Path(__file__).resolve().parent
    head = subprocess.run(["git", "rev-parse", "HEAD"], capture_output=True, text=True, cwd=folder)
    revision = head.stdout.strip() if not head.returncode else ""
    if not a.smoke and (not revision or subprocess.check_output(
            ["git", "status", "--porcelain"], cwd=folder)):
        p.error("formal trials require a clean Git checkout")
    return a, revision


def run(a, revision, *, interop=False, endpoints=None):
    a.out.mkdir(parents=True)
    meta = dict(vars(a), revision=revision, interop=interop)
    (a.out / "environment.json").write_text(json.dumps(meta, default=str, indent=2))
    rng, rows = random.Random(a.seed), []
    trial_args = ["-warm=25ms", "-duration=50ms", "-timeout=10s"] if a.smoke else []
    with (a.out / "trials.jsonl").open("x") as log:
        for i in range(1 if a.smoke or interop else 10):
            for side in rng.sample("LQ", 2):
                host = f"[{a.host}]" if a.host.version == 6 else str(a.host)
                receiver = opposite(side) if interop else side
                cmd = [a.binary, "-side", side, "-peer", receiver,
                       "-addr", f"{host}:{a.port + (receiver == 'Q')}",
                       "-name", a.name, "-cert", a.cert, "-version", str(a.version), "-cc", a.cc,
                       "-delay", f"{a.delay_ms}ms", "-loss", str(a.loss), "-seed", str(a.seed+i),
                       *trial_args]
                wall, mono = time.time_ns(), time.monotonic_ns()
                try:
                    res = subprocess.run(cmd, capture_output=True, text=True, timeout=200)
                except subprocess.TimeoutExpired:
                    res = subprocess.CompletedProcess(cmd, 124, "", "trial timed out")
                suspended = timing_interrupted(time.time_ns()-wall, time.monotonic_ns()-mono)
                row = json.loads(res.stdout) if not res.returncode else {"error": res.stderr}
                row.update(case="interop" if interop else "up", side=side, round=i, exit=res.returncode,
                           version=a.version, cc=a.cc, timing_interrupted=suspended,
                           delay_ms=a.delay_ms, loss=a.loss, seed=a.seed+i)
                try:
                    if res.returncode:
                        raise SystemExit(res.stderr)
                    check(row, revision, a.smoke, interop=interop)
                    row["mbps"] = row["Bytes"] * 8000 / row["Elapsed"]
                finally:
                    print(json.dumps(row, allow_nan=False), file=log, flush=True)
                machines = row["Client"], row["Server"]
                if endpoints is None:
                    endpoints = machines
                elif machines != endpoints:
                    raise ValueError("endpoint or runtime configuration changed")
                rows.append(row)
                print(i, side, "->", receiver, round(row["mbps"], 2), "Mbit/s", flush=True)
    return rows


def summarize(rows, seed):
    _, _, left, right, ratio, lo, hi = next(intervals(rows, seed))
    result = dict(L_mbps=left, Q_mbps=right, ratio=ratio, lower95=lo, upper95=hi,
                  passes_5pct_margin=lo >= .95, lower_bound_at_least_parity=lo >= 1)
    if rows[0]["cc"] == "auto":
        result.update(auto_summary(rows))
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--version", type=int, choices=(1, 2), default=1)
    p.add_argument("--cc", choices=CONTROLLERS, default="newreno")
    add_options(p)
    a, revision = prepare(p, p.parse_args())
    rows = run(a, revision)
    if a.smoke:
        print("Smoke only. No performance verdict.")
        return
    summary = summarize(rows, a.seed)
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(summary)
    if not summary["passes_5pct_margin"]:
        raise SystemExit("paired throughput lower bound below 0.95")
    if not summary["lower_bound_at_least_parity"]:
        print("The 5% margin is met. Parity is unproven.")


if __name__ == "__main__":
    main()
