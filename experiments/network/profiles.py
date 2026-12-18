"""Single-host Linux QUIC controller diagnostics, with one isolated path per upload."""
import argparse
import contextlib
import json
import math
import os
from pathlib import Path
import random
import re
import signal
from statistics import median, quantiles
import subprocess
import sys
import tempfile
import time

import netns
from evidence import CONTROLLERS, auto_summary, impairment, require_int, transfer
from paired import timing_interrupted

# Each direction: delay in microseconds, random loss in percent, rate in Mbit/s.
PROFILES = {
    "short": (1000, 0, 200),
    "long": (40000, 0, 100),
    "limited": (10000, 0, 8),
    "loss": (12500, 1, 100),
    "severe": (40000, 2, 20),
}
PROFILES["long-bulk"] = PROFILES["long"]
BASELINE = "quic-go-default"
CASES = (*CONTROLLERS, BASELINE)
SEED, ROUNDS, WARM, DURATION = 9369, 10, 2, 10


def schedule():
    rng = random.Random(SEED)
    for block in range(ROUNDS):
        for cc in rng.sample(CASES, len(CASES)):
            yield block, cc


def options(profile):
    delay, loss, rate = PROFILES[profile]
    # Allow two round-trip bandwidth-delay products in 1200-byte packets.
    limit = max(64, math.ceil(4 * delay * rate / (8 * 1200)))
    return ["limit", str(limit), "delay", f"{delay}us", "loss", f"{loss}%", "rate", f"{rate}mbit"]


def check(record, revision, profile, block, cc):
    if (record.get("error") or record["exit"] != 0 or record["timing_interrupted"] is not False
            or (record["profile"], record["options"], record["block"], record["cc"])
            != (profile, options(profile), block, cc)):
        raise ValueError(f"invalid or failed trial {profile} {block} {cc}")
    side = "Q" if cc == BASELINE else "L"
    row = record["trial"]
    transfer(row, side, side, cc, 1)
    impairment(row, 0, 0, False)
    require_int(row["WarmElapsed"], WARM * 10**9)
    require_int(row["Elapsed"], DURATION * 10**9)
    require_int(row["Stats"]["RTT"], PROFILES[profile][0] * 1600)  # 80% of nominal RTT
    host = row["Client"]
    server = row["Server"].copy()
    bulk = server.pop("BulkReceive", False)
    if bulk is not (profile == "long-bulk" and side == "L") or "BulkReceive" in host:
        raise ValueError("incorrect receiver configuration")
    if (host != server or host["OS"] != "linux" or host["Dirty"] is not False
            or not re.fullmatch(r"[0-9a-f]{64}", host["BootHash"])
            or not revision or host["Revision"] != revision):
        raise ValueError("expected one clean Linux build of this revision on one kernel")
    for direction in ("upload", "return"):
        before, after = record["before"][direction], record["after"][direction]
        if after["packets"] <= before["packets"] or after["drops"] < before["drops"]:
            raise ValueError("invalid netem counters")


def summarize(records, revision, profile):
    if len(records) != ROUNDS * len(CASES):
        raise ValueError("incomplete profile")
    rates = {cc: [] for cc in CASES}
    drain = {cc: [] for cc in CASES}
    drops = {"upload": 0, "return": 0}
    for record, (block, cc) in zip(records, schedule()):
        check(record, revision, profile, block, cc)
        row = record["trial"]
        if row["Client"] != records[0]["trial"]["Client"]:
            raise ValueError("host or runtime changed during measurement")
        rates[cc].append(row["Bytes"] * 8000 / row["Elapsed"])
        drain[cc].append(row["Elapsed"] / 1e6 - DURATION * 1000)
        for direction in drops:
            drops[direction] += record["after"][direction]["drops"] - record["before"][direction]["drops"]
    if PROFILES[profile][1] and not all(drops.values()):
        raise ValueError("missing observed drops on a lossy path")
    result = {}
    for cc, values in rates.items():
        q1, _, q3 = quantiles(values, method="inclusive")
        ratio = median(v / b for v, b in zip(values, rates[BASELINE]))
        result[cc] = dict(median_mbps=median(values), iqr_mbps=q3-q1,
                          median_drain_ms=median(drain[cc]), median_paired_ratio=ratio)
    result["auto"].update(auto_summary(r["trial"] for r in records))
    return dict(diagnostic_only=True, revision=revision, profile=profile, drops=drops, results=result)


def trial(args, cert, key, record):
    cc = record["cc"]
    side = "Q" if cc == BASELINE else "L"
    with contextlib.ExitStack() as stack:
        a, b = netns.topology(stack)
        for ns, dev in ((a, "lqout"), (b, "lqin")):
            netns.run(*netns.NS, ns, "tc", "qdisc", "replace", "dev", dev, "root",
                      "netem", *record["options"])

        def snapshot():
            return {"upload": netns.counters(a, "lqout"), "return": netns.counters(b, "lqin")}

        log = args.out / f"{record['block']}-{cc}.log"
        out = stack.enter_context(log.open("x"))
        listener = netns.probe(b, 60, args.binary, cert, 1) + [
            "-serve", "-key", str(key), "-side", side]
        if args.profile == "long-bulk" and side == "L":
            listener.append("-bulk-receive")
        proc = subprocess.Popen(listener, stdout=out, stderr=subprocess.STDOUT)
        stack.callback(netns.stop_listener, b, proc)
        deadline = time.monotonic() + 5
        while "listening on " not in log.read_text():
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"receiver startup failed, see {log.name}")
            time.sleep(.05)
        cmd = netns.probe(a, 50, args.binary, cert, 1) + [
            "-side", side, "-name", "probe.test", "-timeout=45s",
            f"-warm={WARM}s", f"-duration={DURATION}s"]
        if side == "L":
            cmd += ["-cc", cc]
        record["before"] = snapshot()
        wall, mono = time.time_ns(), time.monotonic_ns()
        result = subprocess.run(cmd, capture_output=True, text=True)
        record.update(exit=result.returncode, stderr=result.stderr, stdout=result.stdout,
                      timing_interrupted=timing_interrupted(time.time_ns()-wall, time.monotonic_ns()-mono))
        record["after"] = snapshot()
        if result.returncode or proc.poll() is not None:
            raise RuntimeError(f"endpoint failed, see {log.name} and trial stderr")
        record["trial"] = json.loads(result.stdout)
        del record["stdout"]


def measure(args, revision):
    args.binary = args.binary.resolve(strict=True)
    args.out.mkdir(parents=True)
    signal.signal(signal.SIGTERM, netns.interrupted)
    with tempfile.TemporaryDirectory() as private, (args.out / "trials.jsonl").open("x") as log:
        cert, key = Path(private)/"cert.pem", Path(private)/"key.pem"
        netns.run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
                  "-subj", "/CN=probe.test", "-addext", "subjectAltName=DNS:probe.test",
                  "-out", str(cert), "-keyout", str(key))
        for block, cc in schedule():
            record = dict(diagnostic_only=True, profile=args.profile, options=options(args.profile),
                          block=block, cc=cc)
            try:
                trial(args, cert, key, record)
                check(record, revision, args.profile, block, cc)
                print(f"Block {block} {cc} verified", flush=True)
            except (RuntimeError, ValueError, OSError, subprocess.SubprocessError, KeyError) as err:
                record["error"] = str(err)
                print(f"Block {block} {cc} failed: {err}", flush=True)
            finally:
                print(json.dumps(record), file=log, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("profile", choices=PROFILES)
    parser.add_argument("out", type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--binary", type=Path)
    mode.add_argument("--audit", metavar="REVISION", help="recompute an archived profile offline")
    args = parser.parse_args()
    revision = args.audit
    if args.binary:
        if sys.platform != "linux" or os.getuid() == 0:
            parser.error("use a non-root user with passwordless sudo on a disposable Linux runner")
        revision = netns.run("git", "-C", str(Path(__file__).resolve().parent), "rev-parse", "HEAD").strip()
        measure(args, revision)
    records = [json.loads(line) for line in (args.out / "trials.jsonl").read_text().splitlines()]
    report = summarize(records, revision, args.profile)
    if args.binary:
        (args.out / "summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(f"{args.profile} diagnostic only (Mbit/s, IQR, drain ms, paired ratio vs quic-go)")
    for cc, stats in report["results"].items():
        print(f"{cc} {stats['median_mbps']:.3f} {stats['iqr_mbps']:.3f} "
              f"{stats['median_drain_ms']:.2f} {stats['median_paired_ratio']:.4f}")
    auto = report["results"]["auto"]
    print(f"auto switched in {auto['switched_uploads']}/{ROUNDS} uploads, "
          f"{auto['total_switches']} switches, {auto['finished_on_bbr']} finished on BBRv1")


if __name__ == "__main__":
    main()
