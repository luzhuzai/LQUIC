"""Paired process-level loopback trials. Exit nonzero for any invalid pair."""
import argparse
import hashlib
import json
import math
import os
import platform
import random
import re
import statistics
import subprocess
import tempfile
import time
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

ROOT = Path(__file__).resolve().parent
# binary, bytes per exchange, concurrency, measured count
CASES = {
    "single": ("h3", 1024, 1, 1000),
    "rpc": ("h3", 1024, 16, 10000),
    "h3": ("h3", 65536, 16, 1024),
    "raw": ("raw", 65536, 16, 1024),
    "smallraw": ("raw", 1024, 16, 10000),
    "duplex": ("bulk", 1 << 24, 1, 4),
    "up": ("bulk", 1 << 24, 1, 4),
    "down": ("bulk", 1 << 24, 1, 4),
}


def capture(*cmd):
    return subprocess.check_output(cmd, cwd=ROOT, text=True).strip()


def power_state():
    if platform.system() != "Darwin":
        return None
    return subprocess.run(["/usr/bin/pmset", "-g", "batt"], capture_output=True, text=True).stdout.strip()


def number(v):
    if not isinstance(v, str):
        return float(v)
    if re.fullmatch(r"(?:[0-9]+h)?[0-9]+m[0-9.]+s", v):
        return sum(float(x) * {"h": 3600, "m": 60, "s": 1}[u] * 1e6
                   for x, u in re.findall(r"([0-9.]+)([hms])", v))
    for suffix, scale in (("ns", .001), ("µs", 1), ("ms", 1000), ("s", 1000000)):
        if v.endswith(suffix):
            return float(v[:-len(suffix)]) * scale
    return float(v)


def timing_interrupted(wall_ns, monotonic_ns):
    # On Darwin and Linux the monotonic clock excludes suspended time.
    # A large wall-clock correction also makes the trial unsuitable.
    return abs(wall_ns - monotonic_ns) > 1_000_000_000


RSS_METRICS = ("client_rss", "server_rss", "rss")
RSS_LIMIT = Decimal("1.010")


def rss_upper(value):
    """Round the final RSS ratio bound once, never the samples or the bootstrap."""
    if not math.isfinite(value) or value <= 0:
        raise ValueError("invalid RSS ratio")
    return Decimal(str(value)).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)


def paired_interval(left, right, rng):
    """Return side medians and a 95% bootstrap interval for the median paired ratio."""
    if not left or len(left) != len(right):
        raise ValueError("expected equal, nonempty paired observations")
    if any(type(v) not in (int, float) or not math.isfinite(v) or v <= 0
           for values in (left, right) for v in values):
        raise ValueError("expected positive finite measurements")
    ratios = [a / b for a, b in zip(left, right)]
    if any(not math.isfinite(v) or v <= 0 for v in ratios):
        raise ValueError("invalid measurement ratio")
    boots = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) for _ in range(10000))
    return statistics.median(left), statistics.median(right), statistics.median(ratios), boots[249], boots[9749]


def endpoint_metrics(row):
    """Derive split-process CPU seconds per completion (or GiB) and peak RSS bytes."""
    def count(key):
        value = row[key]
        if type(value) not in (str, int) or int(value) <= 0:
            raise ValueError(f"expected a positive integer for {key}")
        return int(value)

    # A timed HTTP/3 run prints n before measurement, so use the verified count.
    if "mbps" in row:
        directions = count("directions")
        if directions not in (1, 2):
            raise ValueError("invalid bulk transfer directions")
        units = count("n") * count("body") * directions / (1 << 30)
    else:
        units = count("completed")
    metrics = {}
    for side in ("client", "server"):
        cpu = row[side + "_cpu_s"]
        if type(cpu) not in (str, int, float) or not math.isfinite(float(cpu)) or float(cpu) <= 0:
            raise ValueError(f"invalid {side} CPU seconds")
        metrics[side + "_cpu_unit"] = float(cpu) / units
        metrics[side + "_rss"] = count(side + "_rss")
    for metric in ("cpu_unit", "rss"):
        metrics[metric] = metrics["client_" + metric] + metrics["server_" + metric]
    return metrics


def intervals(rows, seed):
    if not rows:
        raise ValueError("no results")
    rng = random.Random(seed)
    # Extra metrics must not change the bootstrap samples for later cases.
    endpoint_rng = random.Random(seed)
    for case in sorted(set(r["case"] for r in rows)):
        group = [r for r in rows if r["case"] == case]
        split = any("server_cpu_s" in r for r in group)
        pairs = {}
        for r in group:
            pair = pairs.setdefault(r["round"], {})
            if r.get("timing_interrupted"):
                raise ValueError("suspend or wall clock discontinuity")
            if r["exit"] or r["side"] in pair or not ({"mbps", "req/s"} & r.keys()):
                raise ValueError("duplicate or failed trial")
            pair[r["side"]] = {**r, **endpoint_metrics(r)} if split else r
        if any(set(pair) != {"L", "Q"} for pair in pairs.values()):
            raise ValueError("incomplete pair")
        def values(metric, side):
            return [number(pair[side][metric]) for pair in pairs.values()]
        first = next(iter(pairs.values()))["L"]
        for metric in ["mbps" if "mbps" in first else "req/s", "p50", "p99", "alloc_B", "allocs", "cpu_unit", "rss"]:
            if metric not in first:
                continue
            yield case, metric, *paired_interval(values(metric, "L"), values(metric, "Q"), rng)
        if split:
            for metric in ("client_cpu_unit", "server_cpu_unit", "client_rss", "server_rss"):
                yield case, metric, *paired_interval(values(metric, "L"), values(metric, "Q"), endpoint_rng)


def summarize(rows, seed):
    for case, metric, left, right, median, low, high in intervals(rows, seed):
        if metric in RSS_METRICS:
            high = rss_upper(high)
        print(f"{case:9} {metric:9} {left:12.6g} {right:12.6g} "
              f"{median:6.3f} [{low:.3f}, {high:.3f}]")


def endpoint_pair(side, fixed_client, fixed_server):
    """The standalone benchmarks use L and Q for homogeneous endpoints."""
    client, server = fixed_client or side, fixed_server or side
    return client if client == server else client + server


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--rounds", type=int, default=10)
    parser.add_argument("--seed", type=int, default=9369)
    parser.add_argument("--cases", nargs="+", choices=CASES, default=list(CASES))
    parser.add_argument("--count", type=int)
    parser.add_argument("--seconds", type=int, default=0)
    parser.add_argument("--warm-seconds", type=int, default=0)
    parser.add_argument("--size", type=int)
    parser.add_argument("--counters", action="store_true")
    parser.add_argument("--concurrency", type=int)
    parser.add_argument("--rate", type=int, default=0)
    parser.add_argument("--timerfd", action="store_true", help="diagnose scheduled arrivals using Linux timerfd")
    parser.add_argument("--warm", type=int, default=0)
    parser.add_argument("--procs", type=int, default=os.cpu_count())
    parser.add_argument("--connections", type=int, default=1)
    parser.add_argument("--idle", type=int, default=0)
    parser.add_argument("--slow", type=int, default=0)
    parser.add_argument("--slow-ms", type=int, default=0)
    parser.add_argument("--split", action="store_true", help="run a separate server process")
    parser.add_argument("--fixed-client", choices=["L", "Q"])
    parser.add_argument("--fixed-server", choices=["L", "Q"])
    parser.add_argument("--match", action="store_true")
    parser.add_argument("--samples", action="store_true")
    parser.add_argument("--streams", type=int)
    parser.add_argument("--background-mbps", type=int, default=0)
    parser.add_argument("--download", action="store_true")
    parser.add_argument("--histograms", action="store_true")
    parser.add_argument("--summary", action="store_true")
    args = parser.parse_args()
    out = args.output.resolve()
    log = out / "trials.jsonl"
    if args.summary:
        if (out / "interrupted.json").exists():
            parser.error("interrupted run excluded from summaries")
        meta = json.loads((out / "environment.json").read_text())
        return summarize([json.loads(line) for line in log.read_text().splitlines()], meta["args"]["seed"])
    active = args.connections - args.idle
    if args.idle < 0 or active < 1 or not 0 <= args.slow <= active or args.slow_ms < 0 or bool(args.slow) != bool(args.slow_ms):
        parser.error("invalid active, idle or slow connection mix")
    if args.connections != 1 or args.slow:
        for case in args.cases:
            if CASES[case][0] != "h3" or active > (args.concurrency or CASES[case][2]):
                parser.error("connection mix requires HTTP/3 with at least one worker per active connection")
        if args.counters:
            parser.error("per-client counters require one connection")
    if args.fixed_client and args.fixed_server:
        parser.error("only one endpoint can be fixed")
    if args.timerfd and (platform.system() != "Linux" or args.rate <= 0):
        parser.error("--timerfd requires Linux and a positive --rate")
    if args.download and not args.background_mbps or not 0 <= args.background_mbps <= 100000:
        parser.error("invalid background rate or direction")
    if args.streams is not None and not 1 <= args.streams <= (1 << 60):
        parser.error("invalid stream limit")
    if args.background_mbps and (not args.rate or args.cases != ["smallraw"]):
        parser.error("background tests require --cases smallraw and --rate")
    if args.rate and any(CASES[c][0] == "bulk" for c in args.cases):
        parser.error("RATE applies to request cases only")
    if min(args.seconds, args.warm_seconds, args.rate, args.warm) < 0 or min(args.rounds, args.procs) < 1:
        parser.error("invalid duration, rate, rounds or CPU count")
    if args.count is not None and args.count < 1 or args.concurrency is not None and args.concurrency < 1:
        parser.error("count and concurrency must be positive")
    if args.size is not None and args.size < 0:
        parser.error("negative body size")
    if args.seconds and args.count or args.warm_seconds and args.warm:
        parser.error("choose either time or count")
    if len(set(args.cases)) != len(args.cases):
        parser.error("duplicate case")
    out.mkdir(parents=True)
    rng = random.Random(args.seed)
    digest = hashlib.sha256()
    for path in sorted(ROOT.parent.rglob("*")):
        if path.is_file() and path.suffix in {".go", ".mod", ".sum", ".py"}:
            digest.update(str(path.relative_to(ROOT.parent)).encode() + b"\0" + path.read_bytes())
    env = dict(os.environ)
    for name in ("BENCH_ROLE", "SAMPLES", "HISTOGRAM", "STREAMS", "PROFILE", "LOCKS", "STATIC", "V2", "LARGE"):
        env.pop(name, None)
    if args.streams:
        env["STREAMS"] = str(args.streams)
    env.update(CONNECTIONS=str(args.connections), IDLE=str(args.idle), SLOW=str(args.slow), SLOW_MS=str(args.slow_ms))
    env.update(SPLIT=str(int(args.split)), BACKGROUND=str(args.background_mbps), BACKGROUND_DOWN=str(int(args.download)))
    env.update(SECONDS_RUN=str(args.seconds), WARM_SECONDS=str(args.warm_seconds), COUNTERS=str(int(args.counters)))
    env.update(GOMAXPROCS=str(args.procs), MATCH=str(int(args.match)), RATE=str(args.rate), WARM=str(args.warm_seconds*args.rate + int(bool(args.warm_seconds and args.rate)) + args.warm))
    isolated = args.split and platform.system() == "Linux"
    meta = dict(isolated_launcher=isolated, args=vars(args), toolchain=capture("go", "version"), head=capture("git", "rev-parse", "HEAD"),
                machine=platform.uname(), source=digest.hexdigest(), modules=capture("go", "list", "-m", "all"))
    (out / "environment.json").write_text(json.dumps(meta, default=str, indent=2))
    rows = []
    with tempfile.TemporaryDirectory() as work, log.open("w") as f:
        launcher = []
        if isolated:
            launcher = [work+"/launch"]
            subprocess.run(["go", "build", "-mod=readonly", "-o", *launcher, "./internal/launch"],
                           cwd=ROOT, check=True)
        for binary, pkg in [("h3", "."), ("raw", "./raw"), ("bulk", "./bulk")]:
            flags = ["-tags=lquic_timerfd"] if args.timerfd else []
            subprocess.run(["go", "build", "-mod=readonly", *flags, "-o", work+"/"+binary, pkg], cwd=ROOT, check=True)
        for i in range(args.rounds):
            for case in args.cases:
                binary, size, workers, n = CASES[case]
                size = args.size if args.size is not None else size
                n = args.seconds*args.rate + 1 if args.seconds and args.rate else args.count or n
                env.update(DUPLEX=str(int(case=="duplex")), C=str(args.concurrency or workers), SIZE=str(size), N=str(n), DOWN=str(int(case == "down")))
                order = rng.sample(["L", "Q"], 2)
                for side in order:
                    if args.histograms and binary != "bulk":
                        env["HISTOGRAM"] = str(out/f"{i}-{case}-{side}.csv")
                    if args.samples and binary != "bulk":
                        env["SAMPLES"] = str(out/f"{i}-{case}-{side}.bin")
                    with tempfile.TemporaryFile() as stream:
                        implementation = endpoint_pair(side, args.fixed_client, args.fixed_server)
                        power_start = power_state()
                        load_start = os.getloadavg()
                        wall_start = time.time_ns()
                        mono_start = time.monotonic_ns()
                        proc = subprocess.Popen([*launcher, work+"/"+binary, implementation], env=env, stdout=stream, stderr=subprocess.STDOUT)
                        _, status, usage = os.wait4(proc.pid, 0)
                        wall_ns = time.time_ns() - wall_start
                        mono_ns = time.monotonic_ns() - mono_start
                        proc.returncode = os.waitstatus_to_exitcode(status)
                        stream.seek(0)
                        raw = stream.read().decode(errors="replace").strip()
                    row = dict(re.findall(r"(\S+?)=(\S+)", raw))
                    units = int(row.get("n", n))*size*int(row.get("directions", 1))/(1 << 30) if binary == "bulk" else int(row.get("completed",n))
                    units = max(units, 1e-12)
                    row.update(power_start=power_start, power_end=power_state(),
                               load_start=load_start, load_end=os.getloadavg(),
                               start_unix_ns=wall_start, wall_ns=wall_ns, monotonic_ns=mono_ns,
                               timing_interrupted=timing_interrupted(wall_ns, mono_ns))
                    row.update(case=case, side=side, round=i, order=order, output=raw, exit=proc.returncode,
                               process_cpu_s=usage.ru_utime+usage.ru_stime, cpu_unit=float(row.get("cpu_s", 0))/units,
                               rss=usage.ru_maxrss*(1 if platform.system()=="Darwin" else 1024))
                    if args.split and not proc.returncode and "server_cpu_s" in row:
                        # The wait4 peak includes the driver child. Never use it to
                        # replace either endpoint's own RUSAGE_SELF measurement.
                        if isolated:
                            row["launcher_tree_rss"] = row["rss"]
                        row["client_cpu_s"] = row["cpu_s"]
                        row["cpu_unit"] += float(row["server_cpu_s"]) / units
                        row["rss"] = int(row["client_rss"]) + int(row["server_rss"])
                        for metric in ("alloc_B", "allocs"):
                            row["client_" + metric] = row[metric]
                            row[metric] = int(row[metric]) + int(row["server_" + metric])
                    f.write(json.dumps(row, ensure_ascii=False)+"\n")
                    f.flush()
                    if row["timing_interrupted"]:
                        raise SystemExit("suspend or clock discontinuity during trial, results invalid")
                    if proc.returncode or (args.split and "server_cpu_s" not in row) or ("mbps" if binary=="bulk" else "req/s") not in row:
                        raise SystemExit(raw)
                    rows.append(row)
    summarize(rows, args.seed)


if __name__ == "__main__":
    main()
