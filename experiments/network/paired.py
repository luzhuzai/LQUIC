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

from evidence import impairment, transfer

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
from compare import intervals, timing_interrupted


def check(row, revision, smoke):
    transfer(row, row["side"], row["side"], row["cc"], row["version"])
    impairment(row, row["delay_ms"], row["loss"], smoke)
    if row["timing_interrupted"]:
        raise ValueError("suspend or wall clock discontinuity")
    if smoke:
        return
    if row["Elapsed"] < 60_000_000_000 or row["WarmElapsed"] < 10_000_000_000:
        raise ValueError("short measurement")
    for m in (row["Client"], row["Server"]):
        if (m["OS"] != "linux" or not re.fullmatch(r"[0-9a-f]{64}", m["BootHash"])
                or m["Dirty"] is not False or not revision or m["Revision"] != revision):
            raise ValueError("both binaries must be clean builds of this commit on Linux")
    if row["Client"]["BootHash"] == row["Server"]["BootHash"]:
        raise ValueError("same Linux kernel on both ends")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("out", type=Path)
    p.add_argument("--binary", default="./netprobe")
    p.add_argument("--host", required=True, type=ipaddress.ip_address)
    p.add_argument("--port", type=int, default=4433, help="LQUIC port. quic-go uses the next port.")
    p.add_argument("--name", required=True, help="TLS name on the certificate")
    p.add_argument("--cert", required=True, help="PEM trust anchor")
    p.add_argument("--version", type=int, choices=(1, 2), default=1)
    p.add_argument("--cc", choices=("newreno", "cubic", "bbr", "bbr2"), default="newreno")
    p.add_argument("--delay-ms", type=int, default=0)
    p.add_argument("--loss", type=float, default=0.0, help="upstream loss fraction")
    p.add_argument("--seed", type=int, default=9369)
    p.add_argument("--smoke", action="store_true")
    a = p.parse_args()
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
    a.out.mkdir(parents=True)
    meta = dict(vars(a), revision=revision)
    (a.out / "environment.json").write_text(json.dumps(meta, default=str, indent=2))
    rng, rows = random.Random(a.seed), []
    trial_args = ["-warm=25ms", "-duration=50ms", "-timeout=10s"] if a.smoke else []
    with (a.out / "trials.jsonl").open("x") as log:
        for i in range(1 if a.smoke else 10):
            for side in rng.sample("LQ", 2):
                host = f"[{a.host}]" if a.host.version == 6 else str(a.host)
                cmd = [a.binary, "-side", side, "-addr", f"{host}:{a.port + (side == 'Q')}",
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
                row.update(case="up", side=side, round=i, exit=res.returncode,
                           version=a.version, cc=a.cc, timing_interrupted=suspended,
                           delay_ms=a.delay_ms, loss=a.loss, seed=a.seed+i)
                try:
                    if res.returncode:
                        raise SystemExit(res.stderr)
                    check(row, revision, a.smoke)
                    row["mbps"] = row["Bytes"] * 8000 / row["Elapsed"]
                finally:
                    print(json.dumps(row, allow_nan=False), file=log, flush=True)
                if rows and any(row[k] != rows[0][k] for k in ("Client", "Server")):
                    raise ValueError("endpoint or runtime configuration changed")
                rows.append(row)
                print(i, side, round(row["mbps"], 2), "Mbit/s", flush=True)
    if a.smoke:
        print("Smoke only. No performance verdict.")
        return
    _, _, left, right, ratio, lo, hi = next(intervals(rows, a.seed))
    summary = dict(L_mbps=left, Q_mbps=right, ratio=ratio, lower95=lo, upper95=hi,
                   passes_5pct_margin=lo >= .95, lower_bound_at_least_parity=lo >= 1)
    (a.out / "summary.json").write_text(json.dumps(summary, indent=2))
    print(summary)
    if lo < .95:
        raise SystemExit("paired throughput lower bound below 0.95")
    if lo < 1:
        print("The 5% margin is met. Parity is unproven.")


if __name__ == "__main__":
    main()
