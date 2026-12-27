"""Recompute the 10k paired comparison or check one continuous endurance run."""
import argparse
import datetime
import hashlib
import json
import math
import random
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "benchmarks"))
from compare import RSS_LIMIT, intervals, paired_interval, rss_upper

SECOND = 10**9
RUNTIME = ("OS", "Arch", "Go", "Procs", "vcs.modified", "vcs.revision")
BOUNDED = "bounded-v1"
ECHO_MODES = (BOUNDED, "per-connection-v1")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def schedule(seed, formal):
    rng = random.Random(seed)
    for i in range(10 if formal else 1):
        for side in rng.sample("LQ", 2):
            yield i, side


def settings(env, side, minutes=0, preflight=False):
    formal = env["formal"]
    require(env.get("echo_mode") in ECHO_MODES, "missing or unknown echo mode")
    return dict(Impl="lquic" if side == "L" else "quic-go", Connections=env["connections"],
                EchoMode=env["echo_mode"], Workers=env["workers"], PacketWorkers=env["packet_workers"] if side == "L" else 0,
                Cycles=1, Warm=(10 if formal else 1) * SECOND, Sample=60 * SECOND,
                Duration=(minutes * 60 or (60 if formal else 2)) * SECOND,
                Pause=0 if formal and not minutes else SECOND // 10,
                Deadline=10 * SECOND, Settle=15 * SECOND, ResidualMiB=32, GrowthMiB=128,
                PreflightOnly=preflight)


def check_preflight(meta, expected, revision):
    require(meta["Phase"] == "preflight" and meta["Settings"] == expected,
            "unexpected implementation, workload or limits")
    require(meta["Arch"] and meta["Go"] and meta["Procs"] > 0, "missing runtime details")
    if revision is not None:
        require(re.fullmatch("[0-9a-f]{40}", revision) and meta["OS"] == "linux" and
                meta["vcs.modified"] == "false" and meta["vcs.revision"] == revision,
                "formal measurements require a clean Linux build of the specified revision")
    limits = meta["Limits"]
    sockets = expected["Connections"] + 1
    require(limits["OpenFDs"] == meta["Baseline"]["FDs"] and
            limits["OpenFDs"] + sockets + 64 == limits["RequiredFDs"] <= limits["SoftFDLimit"] and
            (meta["OS"] != "linux" or limits["EphemeralPorts"] >= sockets),
            "insufficient socket budget")


def delta(record, base):
    usage = record["Usage"]
    for k in ("LiveHeap", "Sockets", "Goroutines", "FDs", "PeakRSS", "CPU", "Stack", "HeapObjects"):
        require(type(usage[k]) is int and usage[k] >= 0 and type(base[k]) is int and base[k] >= 0,
                f"invalid resource counter {k}")
    expected = {k: usage[k] - base[k] for k in ("LiveHeap", "Sockets", "Goroutines", "FDs")}
    require(record["Delta"] == expected, "resource delta disagrees with raw counters")
    return expected


def check_run(records, expected, revision, preflight=None, *, retained_failure=False):
    for r in records[:-1] if retained_failure else records:
        if r.get("Phase") == "failure":
            raise ValueError(f"failed run: {r.get('Error', 'no details')}")
    require(len(records) >= 6, "incomplete run")
    meta, setup, warm, *samples, closed, final = records
    check_preflight(meta, expected, revision)
    if preflight:
        require(all(meta.get(k) == preflight.get(k) for k in RUNTIME), "runtime or build changed")
    require(setup["Phase"] == "setup" and warm["Phase"] == "warm" and
            all(r["Phase"] == "measure" for r in samples) and closed["Phase"] == "closed" and
            all(r["Cycle"] == 1 for r in records[1:-1]), "incomplete or out-of-order cycle")
    require(all(r.get("EchoMode") == expected["EchoMode"] for r in records[1:-1]),
            "missing or inconsistent echo mode")

    base = meta["Baseline"]
    previous = base
    n = expected["Connections"]
    require(setup["Verified"] == n and warm["Elapsed"] >= expected["Warm"], "short setup or warm-up")
    for r in records[1:-2]:
        measured = r["Phase"] == "measure"
        diff = delta(r, warm["Usage"] if measured else base)
        usage = r["Usage"]
        require(usage["CPU"] >= previous["CPU"] and usage["PeakRSS"] >= previous["PeakRSS"],
                "decreasing process CPU or peak RSS")
        if measured:
            require(usage["CPU"] > previous["CPU"], "missing measured CPU time")
            require(diff["LiveHeap"] <= expected["GrowthMiB"] << 20, "excess live heap growth")
        previous = usage
        require(r["Connections"] == n and r["Usage"]["Sockets"] == base["Sockets"] + n + 1 and
                type(r["Verified"]) is int and r["Verified"] >= n and r["Verified"] % n == 0,
                "missing connections or partial sweep")
        if expected["Impl"] == "lquic":
            require(type(r.get("WorkerQueueDrops")) is int and r["WorkerQueueDrops"] == 0,
                    "missing or nonzero worker queue drops")
        else:
            require("WorkerQueueDrops" not in r, "unexpected quic-go worker counter")
        require(type(r["Elapsed"]) is int and r["Elapsed"] > 0 and
                math.isclose(r["PerSecond"], r["Verified"] * SECOND / r["Elapsed"], rel_tol=1e-12),
                "inconsistent throughput")
        require(type(r["P50"]) is int and type(r["P99"]) is int and
                0 < r["P50"] <= r["P99"] and r["Usage"]["PeakRSS"] > 0,
                "invalid latency or RSS")

    elapsed = verified = 0
    duration, sample = expected["Duration"], expected["Sample"]
    require(len(samples) >= duration // sample - 1, "missing endurance samples")
    for r in samples:
        require(elapsed < duration and elapsed < r["Elapsed"] and verified < r["Verified"],
                "stalled or duplicated measurement")
        if r["Elapsed"] < duration:
            require(r["Elapsed"] - elapsed > sample, "premature sample")
        elapsed, verified = r["Elapsed"], r["Verified"]
    require(elapsed >= duration, "short measurement")
    recovered = delta(closed, base)
    require(closed["Usage"]["CPU"] >= previous["CPU"] and
            closed["Usage"]["PeakRSS"] >= previous["PeakRSS"], "decreasing process CPU or peak RSS")
    require(recovered["Sockets"] == 0 and recovered["FDs"] <= 2 and recovered["Goroutines"] <= 2,
            "resource recovery outside limits")
    limit = expected["ResidualMiB"] << 20
    if retained_failure:
        # errors.Join includes every cause. Match the entire terminal error
        # from recoverResources, including the independently calculated delta.
        error = ("resource recovery outside limits: {LiveHeap:%d Goroutines:%d FDs:%d Sockets:%d}"
                 % (recovered["LiveHeap"], recovered["Goroutines"], recovered["FDs"], recovered["Sockets"]))
        require(recovered["LiveHeap"] > limit and type(closed.get("Elapsed")) is int and
                closed["Elapsed"] >= expected["Settle"] and
                final == {"Phase": "failure", "Cycle": 1, "Error": error},
                "expected only retained heap failure after cleanup")
    else:
        require(final == {"Cycles": 1, "Phase": "complete"}, "incomplete cycle")
        require(type(closed.get("Elapsed")) is int and 0 < closed["Elapsed"] <= expected["Settle"],
                "missing or late resource recovery sample")
        require(recovered["LiveHeap"] <= limit, "resource recovery outside limits")
    return samples[-1]


def row(raw, env, i, side, code=0, stderr=b""):
    diagnostic = env.get("diagnose_retained", False)
    require(type(code) is int and (code == 0 or (diagnostic and code == 1)), f"process exited {code}")
    records = [json.loads(line) for line in raw.splitlines()]
    r = check_run(records, settings(env, side), env["revision"], env["preflight"],
                  retained_failure=code == 1)
    # CPU is cumulative nanoseconds for the combined client/server process.
    warm = records[2]
    cpu_ns = r["Usage"]["CPU"] - warm["Usage"]["CPU"]
    receipt = {"case": "scale", "side": side, "round": i, "exit": code, "echo_mode": env["echo_mode"],
               "started": records[0]["Started"], "sha256": hashlib.sha256(raw).hexdigest(),
               "req/s": r["Verified"] * SECOND / r["Elapsed"], "p50": r["P50"] / 1000,
               "p99": r["P99"] / 1000, "cpu_unit": cpu_ns / (SECOND * r["Verified"]),
               "rss": r["Usage"]["PeakRSS"]}
    if diagnostic:
        receipt["retained_bytes"] = records[-2]["Delta"]["LiveHeap"]
        if code:
            receipt["error"] = records[-1]["Error"]
        expected_stderr = (receipt["error"] + "\n").encode() if code else b""
        # quic-go can log the host UDP socket limit once at process start.
        # Preserve this observation separately from the exit cause.
        if side == "Q":
            warning = re.match(
                rb"[0-9]{4}/[0-9]{2}/[0-9]{2} [0-9:]{8} failed to sufficiently increase "
                rb"(receive|send) buffer size \(was: [0-9]+ kiB, wanted: [0-9]+ kiB, got: [0-9]+ kiB\)\. "
                rb"See https://github\.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes for details\.\n", stderr)
            if warning:
                receipt["udp_warning"] = warning[0].decode().strip()
                stderr = stderr[warning.end():]
        require(stderr == expected_stderr, "unexpected diagnostic stderr")
    return receipt


def summarize(rows, seed):
    require(all(r.get("echo_mode") == BOUNDED for r in rows), "formal runs require bounded echo workers")
    summary = {metric: dict(L=l, Q=q, ratio=ratio, lower95=lo, upper95=hi)
               for _, metric, l, q, ratio, lo, hi in intervals(rows, seed)}
    return dict(summary, echo_mode=BOUNDED)


def check_target(summary):
    require(summary["req/s"]["lower95"] > 1, "paired throughput lower bound must exceed 1")
    upper = rss_upper(summary["rss"]["upper95"])
    require(upper <= RSS_LIMIT, f"paired rss rounded upper bound {upper} exceeds {RSS_LIMIT}")
    for metric in ("cpu_unit", "p50"):
        require(summary[metric]["upper95"] < 1, f"paired {metric} upper bound must be below 1")


def diagnostics(rows, seed):
    require([(r["round"], r["side"]) for r in rows] == list(schedule(seed, True)), "expected ten pairs")
    mode = rows[0].get("echo_mode")
    require(mode in ECHO_MODES and all(r.get("echo_mode") == mode for r in rows), "inconsistent echo mode")
    sides = {side: [r for r in rows if r["side"] == side] for side in "LQ"}
    # Match the first bootstrap metric in compare.intervals. That function
    # rightly rejects nonzero process exits, so never send it altered receipts.
    left, right, ratio, lo, hi = paired_interval([r["req/s"] for r in sides["L"]],
                                                 [r["req/s"] for r in sides["Q"]], random.Random(seed))
    recovery = {side: dict(failed=sum(r["exit"] for r in trials),
                           retained_bytes=[r["retained_bytes"] for r in trials])
                for side, trials in sides.items()}
    return dict(diagnostic_only=True, release_eligible=False, pairs=len(sides["L"]), echo_mode=mode,
                recovery=recovery, retained_limit_bytes=32 << 20,
                median_echoes_per_second=dict(L=left, Q=right),
                throughput_ratio=dict(median=ratio, lower95=lo, upper95=hi))


def check_start(trial, previous, profile):
    # Go uses UTC RFC3339Nano. Older Python versions reject nanoseconds.
    require(re.fullmatch(r".{19}(?:[.][0-9]{1,9})?Z", trial["started"]), "invalid start timestamp")
    started = datetime.datetime.strptime(trial["started"][:19], "%Y-%m-%dT%H:%M:%S")
    minimum = (profile["Warm"] + profile["Duration"]) / SECOND
    require(previous is None or (started - previous).total_seconds() >= minimum - 1,
            "overlapping or out-of-order trials")
    return started


def check_paired(root, revision, workers, packet_workers, seed, *, diagnostic=False):
    env = json.loads((root / "environment.json").read_text())
    require(env.get("diagnose_retained", False) is diagnostic, "wrong evidence mode")
    require(diagnostic or env.get("echo_mode") == BOUNDED, "formal runs require bounded echo workers")
    other = "summary.json" if diagnostic else "diagnostics.json"
    require(not (root / other).exists(), "mixed diagnostic and formal evidence")
    require(env["formal"] is True and env["revision"] == revision and env["connections"] == 10000 and
            env["workers"] == workers and env["packet_workers"] == packet_workers and env["seed"] == seed,
            "wrong comparison profile")
    check_preflight(env["preflight"], settings(env, "L", preflight=True), revision)
    receipts = [json.loads(line) for line in (root / "trials.jsonl").read_text().splitlines()]
    require(len(receipts) == 20, "expected ten pairs")
    order = list(schedule(seed, True))
    files = {"trials.jsonl"} | {f"{i}-{side}.jsonl" for i, side in order}
    require({p.name for p in root.glob("*.jsonl")} == files, "unexpected or missing raw trials")
    rows = []
    profile = env["preflight"]["Settings"]
    previous = None
    for (i, side), receipt in zip(order, receipts):
        path = root / f"{i}-{side}.jsonl"
        stderr = path.with_suffix(".stderr").read_bytes() if diagnostic else b""
        trial = row(path.read_bytes(), env, i, side, receipt["exit"], stderr)
        require(trial == receipt, f"{path}: receipt disagrees with raw run")
        previous = check_start(trial, previous, profile)
        rows.append(trial)
    if diagnostic:
        report = diagnostics(rows, seed)
        require(report == json.loads((root / "diagnostics.json").read_text()), "incorrect diagnostic report")
        return report
    summary = summarize(rows, seed)
    require(summary == json.loads((root / "summary.json").read_text()), "incorrect summary")
    check_target(summary)
    return summary


def check_endurance(path, revision, minutes):
    env = dict(formal=True, connections=10000, workers=16, packet_workers=4, echo_mode=BOUNDED)
    records = [json.loads(line) for line in path.read_bytes().splitlines()]
    final = check_run(records, settings(env, "L", minutes), revision)
    return dict(minutes=minutes, samples=len(records)-5, verified=final["Verified"], echo_mode=BOUNDED,
                elapsed_ns=final["Elapsed"], recovered=records[-2]["Delta"])


def main():
    parser = argparse.ArgumentParser()
    modes = parser.add_subparsers(required=True, dest="mode")
    paired = modes.add_parser("paired", aliases=["diagnostics"])
    endurance = modes.add_parser("endurance")
    for p in (paired, endurance):
        p.add_argument("path", type=Path)
        p.add_argument("--revision", required=True)
    paired.add_argument("--workers", type=int, default=16)
    paired.add_argument("--packet-workers", type=int, default=4)
    paired.add_argument("--seed", type=int, default=9369)
    endurance.add_argument("--minutes", required=True, type=int)
    a = parser.parse_args()
    try:
        require(re.fullmatch("[0-9a-f]{40}", a.revision), "expected a full commit SHA")
        if a.mode in ("paired", "diagnostics"):
            require(1 <= a.workers <= 128 and 0 <= a.packet_workers <= 1024, "invalid workers")
            result = check_paired(a.path, a.revision, a.workers, a.packet_workers, a.seed,
                                  diagnostic=a.mode == "diagnostics")
        else:
            require(1 <= a.minutes <= 168 * 60, "invalid duration")
            result = check_endurance(a.path, a.revision, a.minutes)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, AttributeError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
