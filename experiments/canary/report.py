"""Reconcile private drive.py output and write a v1.0.0 canary or business record."""
import argparse
import csv
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from check_release import CONTEXT, SEED, application_intervals, evidence

require = evidence.require
RATE = 10
CANARY = ((10, 10), (60, 50), (5, 0), (60, 0))
PAIRED = ((10, 0), (60, 0))
MODULES = ("/github.com/dunglas/httpsfv/@v/v1.1.2", "/golang.org/x/net/@v/v0.65.0")
APPLICATION = "github.com/goproxy/goproxy"
VERSION = "v0.27.0"
REFERENCE = "github.com/quic-go/quic-go v0.66.0"
HEADER = "phase,start,index,target,module,scheduled_ns,elapsed_us,status".split(",")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def reject_nonfinite(_):
    raise evidence.Invalid("non-finite input")


def manifest(cache, report):
    sizes = {}
    for name in MODULES:
        sizes[name] = 0
        for extension in (".info", ".mod", ".zip"):
            key = name + extension
            data = (cache / key[1:]).read_bytes()
            require(data, "empty cached artifact")
            report["cache"][key] = dict(bytes=len(data), sha256=digest(data))
            sizes[name] += len(data)
    return sizes


def summary(latencies, size):
    n = len(latencies)
    times = sorted(latencies)
    p99 = times[(99*n-1)//100] if n else 0
    require(p99 < 100000, "task P99 reached 100 ms")
    return dict(requests=n, completed=n, errors=0, verified_bytes=size, late=0,
                p50_us=times[(50*n-1)//100] if n else 0, p99_us=p99)


def check_jobs(client, stack, phases, sizes):
    rows = csv.reader(io.StringIO(client["samples_csv"]), strict=True)
    require(next(rows, []) == HEADER, "missing CSV header")
    output = client["output"]
    require(len(output) == len(phases), "wrong phase count")
    start = evidence.count(output[0], "start", 1)
    for i, ((seconds, percent), phase) in enumerate(zip(phases, output)):
        end = evidence.window(phase)
        require((phase["start"], end, phase["percent"]) == (start, start + seconds, percent)
                and phase["stack"] == stack and phase["protocol"] == "h3", "wrong phase or protocol")
        times = {"candidate": [], "control": []}
        verified = {"candidate": 0, "control": 0}
        for j in range(seconds * RATE):
            before = (j * percent + 50) // 100
            target = "candidate" if ((j+1) * percent + 50)//100 > before else "control"
            name = MODULES[len(times[target]) % len(MODULES)]
            planned = (2*j + 1) * 10**9 // (2*RATE)
            row = next(rows, [])
            require(len(row) == len(HEADER) and row[-1] == "ok" and row[:6] == [
                str(i), str(start), str(j), target, name, str(planned)], "job missing, failed or misrouted")
            elapsed = int(row[6])
            require(elapsed > 0 and planned + elapsed * 1000 < seconds * 10**9, "late or invalid completion")
            times[target].append(elapsed)
            verified[target] += sizes[name]
        times["total"] = times["candidate"] + times["control"]
        verified["total"] = sum(verified.values())
        for name, values in times.items():
            sample = phase[name]
            require(all(type(v) is int for v in sample.values()) and sample == summary(values, verified[name]),
                    "summary disagrees with raw job timings or verified bytes")
        start = end
    require(next(rows, None) is None, "unexpected CSV samples")


def verify_timeline(sample):
    """Recompute monitor counters from all 601 observations, including both boundaries."""
    evidence.fields(sample, "start end host ticks_per_sec timeline")
    hz = evidence.count(sample, "ticks_per_sec", 1)
    rows = sample["timeline"]
    require(type(rows) is list and len(rows) == 601 and sample["end"] - sample["start"] == 60,
            "incomplete 60-second monitor timeline")
    peak = 0
    for i, row in enumerate(rows):
        require(type(row) is list and len(row) == 5 and
                all(type(n) is int and 0 <= n < 2**64 for n in row), "invalid monitor observation")
        offset, cpu, rss, busy, total = row
        require(0 <= offset - i * 100_000_000 < 50_000_000, "missed monitor deadline")
        require(rss > 0 and busy <= total, "invalid absolute resource counters")
        if i:
            _, prev_cpu, _, prev_busy, prev_total = rows[i-1]
            require(cpu >= prev_cpu and total > prev_total and 0 <= busy - prev_busy <= total - prev_total,
                    "inconsistent monitor counter progression")
        peak = max(peak, rss)
    first, last = rows[0], rows[-1]
    expected = dict(cpu_us=(last[1] - first[1]) * 1_000_000 // hz, peak_rss_bytes=peak,
                    busy_ticks=last[3] - first[3], total_ticks=last[4] - first[4])
    stats = sample["host"]
    evidence.fields(stats, "cpu_us peak_rss_bytes busy_ticks total_ticks")
    for key in expected:
        require(evidence.count(stats, key, 1) == expected[key], key + " disagrees with monitor timeline")


def check_host(record, role, binary, windows):
    require(record["role"] == role and evidence.count(record, "exit") == 0 and "sampling_error" not in record,
            "wrong role or unsuccessful process")
    require(record["binary"] == binary, "binary digest mismatch")
    require(re.fullmatch(r"[a-f0-9]{64}", record["host"]), "missing host fingerprint")
    require(len(record["samples"]) == len(windows), "incomplete monitor samples")
    for sample, window in zip(record["samples"], windows):
        require((sample["start"], evidence.window(sample)) == window, "incorrect monitoring interval")
        verify_timeline(sample)


def check_server(record, stack, phases, group, port):
    ready, result = record["output"]
    host, number = ready["addr"].rsplit(":", 1)
    ip = ipaddress.ip_address(host)
    require(ip.is_private and not ip.is_loopback and not ip.is_unspecified and int(number) == port,
            "expected the private test address and port")
    require(ready["ready"] is True and ready["stack"] == result["stack"] == stack and result["protocol"] == "h3",
            "server stack or protocol mismatch")
    bins = result["seconds"]
    expected = sum(p[group]["completed"] * 3 for p in phases)
    require(evidence.count(result, "requests") == expected == sum(evidence.count(bins, t, 1) for t in bins),
            "server receipt mismatch")
    require(all(phases[0]["start"] <= int(t) < phases[-1]["end"] for t in bins), "request outside run")
    if len(phases) == len(CANARY):
        restored = phases[-1]
        requests = sum(v for t, v in bins.items() if int(t) >= restored["start"])
        require(requests == 3 * restored[group]["completed"], "rollback traffic mismatch")
    return host


def read_run(folder, stack, sizes, report, canary):
    roles = ["client", "candidate"] + (["control"] if canary else [])
    records = {}
    entry = report["runs"][folder.name] = {}
    for role in roles:
        path = folder / (role + ".json")
        require(path.is_file() and not path.is_symlink(), "missing role file")
        raw = path.read_bytes()
        entry[role] = dict(input_sha256=digest(raw))
        log = path.with_suffix(".log")
        if log.is_file():
            entry[role]["log_sha256"] = digest(log.read_bytes())
        records[role] = json.loads(raw, object_pairs_hook=evidence.unique, parse_constant=reject_nonfinite)
        entry[role]["data"] = {k: v for k, v in records[role].items() if k != "samples_csv"}
    client = records["client"]
    check_jobs(client, stack, CANARY if canary else PAIRED, sizes)
    phases = client["output"]
    windows = [(p["start"], p["end"]) for p in phases[1::2]]
    for role, record in records.items():
        binary = report["stable_binary"] if role == "control" else report["binary"]
        check_host(record, role, binary, windows[:1] if role == "candidate" else windows)
    candidate = records["candidate"]
    require(client["host"] != candidate["host"], "repeated host")
    host = check_server(candidate, stack, phases, "candidate" if canary else "control", 4434 if canary else 4433)
    if canary:
        old = records["control"]
        require(old["host"] == candidate["host"] and check_server(old, stack, phases, "control", 4433) == host,
                "control host mismatch")
    return records


def context(records, sha):
    return dict(application=APPLICATION, version=VERSION, os="linux", sha=sha,
                client_host=records["client"]["host"], server_host=records["candidate"]["host"])


def canary_record(args, sizes, report):
    previous = subprocess.check_output(["git", "rev-parse", "--verify", "refs/tags/v0.4.0^{commit}"],
                                       cwd=ROOT, text=True).strip()
    report["stable_binary"] = digest(args.stable_binary.read_bytes())
    require(report["stable_binary"] != report["binary"], "identical builds")
    records = read_run(args.input / "canary", "L", sizes, report, True)
    _, test, _, rollback = records["client"]["output"]

    def sample(role, i, phase, sha):
        m = records[role]["samples"][i]["host"]
        return dict(sha=sha, start=phase["start"], end=phase["end"],
                    cpu_us=m["cpu_us"], peak_rss_bytes=m["peak_rss_bytes"],
                    **{k: phase[role][k] for k in ("requests", "completed", "errors", "p50_us", "p99_us")})

    data = dict(context(records, args.sha), previous=previous, owner=args.owner, authorization=args.authorization,
                cohort="Deterministic 50% split by complete three-file module job after 10% warm-up",
                start=test["start"], end=test["end"], eligible=test["total"]["requests"], objectives_met=True,
                candidate=sample("candidate", 0, test, args.sha), control=sample("control", 0, test, previous),
                rollback=dict(start=rollback["start"], end=rollback["end"],
                              candidate_requests=rollback["candidate"]["requests"],
                              restored=sample("control", 1, rollback, previous)))
    evidence.rollout(data, args.sha)
    return data


def business_record(args, sizes, report):
    fd = os.open(args.private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        canary = evidence.record(fd, "canary", args.sha, CONTEXT +
                                 " owner authorization objectives_met cohort previous start end eligible candidate control rollback")
        original = json.loads(evidence.read(fd, "canary.report", 16*1024*1024), object_pairs_hook=evidence.unique)
    finally:
        os.close(fd)
    evidence.rollout(canary, args.sha)
    require(original["binary"] == report["binary"] and original["cache"] == report["cache"],
            "canary binary or module cache mismatch")
    # A previous report with only endpoint summaries cannot qualify the paired run.
    windows = [(sample["start"], sample["end"]) for sample in (canary, canary["rollback"])]
    for role in ("client", "control", "candidate"):
        proc = original["runs"]["canary"][role]["data"]
        binary = original["stable_binary"] if role == "control" else original["binary"]
        check_host(proc, role, binary, windows[:1] if role == "candidate" else windows)
    order = random.Random(SEED)
    trials = []
    prior = 0
    for i in range(10):
        for side in order.sample("LQ", 2):
            records = read_run(args.input / f"{i}-{side}", side, sizes, report, False)
            profile = context(records, args.sha)
            require(all(profile[k] == canary[k] for k in profile), "canary hosts or application changed")
            warm, phase = records["client"]["output"]
            require(prior <= warm["start"] and (phase["end"] <= canary["start"] - 10 or
                    warm["start"] >= canary["rollback"]["end"]), "overlapping run")
            prior = phase["end"]
            total = phase["total"]
            trials.append(dict(round=i, side=side, start=phase["start"], end=phase["end"],
                               client=records["client"]["samples"][0]["host"],
                               server=records["candidate"]["samples"][0]["host"],
                               **{k: total[k] for k in ("completed", "errors", "verified_bytes", "p50_us", "p99_us")}))
    data = dict(profile, reference=REFERENCE, jobs=60*RATE, verified_bytes=trials[0]["verified_bytes"],
                seconds=60, trials=trials)
    results = report["intervals"] = application_intervals(data, canary)
    failed = [name for name, interval in results.items() if interval["upper95"] >= 1]
    require(not failed, "upper bound at or above one for " + ", ".join(failed))
    return data


def write(path, payload):
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as f:
        f.write(payload)


def encode(data):
    return (json.dumps(data, sort_keys=True, allow_nan=False, indent=2) + "\n").encode()


def generate(args):
    name = "canary" if args.mode == "canary" else "business"
    directory = args.private
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not directory.is_symlink(), "private directory must not be a symlink")
    require(not any((directory / (name + ext)).exists() for ext in (".json", ".report", ".failed.report")),
            "existing evidence, preserve each attempt separately")
    report = dict(simulation=True, mode=args.mode, owner=args.owner, authorization=args.authorization,
                  sha=args.sha, application=APPLICATION, version=VERSION, license="MIT", reference=REFERENCE,
                  settings=dict(rate=RATE, protocol="h3", quic=1, workers=16, gomaxprocs=2, seed=SEED,
                                phases=CANARY if args.mode == "canary" else PAIRED),
                  targets="No errors, late jobs or byte mismatches. Every phase and cohort P99 under 100 ms.",
                  cache={}, runs={})
    try:
        evidence.commit(args.sha)
        for key in ("owner", "authorization"):
            evidence.reference(report, key)
        report["binary"] = digest(args.binary.read_bytes())
        sizes = manifest(args.cache, report)
        data = canary_record(args, sizes, report) if name == "canary" else business_record(args, sizes, report)
        report["record"] = data
        raw = encode(report)
        envelope = encode(dict(data, report_sha256=digest(raw)))
        require(len(envelope) <= 65536 and len(raw) <= 16*1024*1024, "oversized evidence")
    except (ValueError, OSError, TypeError, IndexError, KeyError, csv.Error, subprocess.CalledProcessError) as exc:
        report["failure"] = str(exc) if isinstance(exc, evidence.Invalid) else "incomplete or malformed input"
        write(directory / (name + ".failed.report"), encode(report))
        raise evidence.Invalid(report["failure"]) from None
    write(directory / (name + ".report"), raw)
    write(directory / (name + ".json"), envelope)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("canary", "paired"))
    for key in ("input", "private", "binary"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--stable-binary", type=Path)
    parser.add_argument("--cache", type=Path)
    for key in ("sha", "owner", "authorization"):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    if args.mode == "canary" and not args.stable_binary:
        parser.error("canary requires --stable-binary")
    if not args.cache:
        root = subprocess.check_output(["go", "env", "GOMODCACHE"], text=True).strip()
        args.cache = Path(root) / "cache/download"
    try:
        generate(args)
    except evidence.Invalid as exc:
        parser.error(str(exc))
    except OSError:
        parser.error("cannot read or store private records")


if __name__ == "__main__":
    main()
