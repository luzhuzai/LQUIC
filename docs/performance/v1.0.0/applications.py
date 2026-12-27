"""Replay a Linux application on loopback or recompute its paired summary."""
import argparse
import csv
import json
import os
import random
import select
import shutil
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "benchmarks"))
from compare import paired_interval

APPS = ("goproxy", "go-containerregistry")
MODULES = ("github.com/dunglas/httpsfv/@v/v1.1.2", "golang.org/x/net/@v/v0.65.0")


def order():
    rng = random.Random(9369)
    for i in range(10):
        for stack in rng.sample("LQ", 2):
            yield i, stack


def lines(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


def summarize(out):
    observations = lines(out / "observations.jsonl")
    app = observations[0]["app"]
    if app not in APPS or len(observations) != 20:
        raise ValueError("expected one application and ten complete pairs")
    values = {}
    for (i, stack), row in zip(order(), observations):
        key = out / f"{app}-{i}-{stack}"
        if (row["app"], row["i"], row["s"]) != (app, i, stack):
            raise ValueError(f"{key} out of order")
        client, server = row["client"], row["server"]
        ready, report = lines(key.with_suffix(".server"))
        if (client["code"] or server["code"] or not ready["ready"] or
                report["requests"] != 360 * (3 if app == "goproxy" else 4) or
                (report["protocol"], report["application"], report["stack"]) != ("h3", app, stack)):
            raise ValueError(f"{key} incomplete process or server data")
        warm, phase = lines(key.with_suffix(".client"))
        for stage, count in ((warm, 40), (phase, 320)):
            t = stage["total"]
            if ((stage["protocol"], stage["application"], stage["stack"]) != ("h3", app, stack)
                    or t["completed"] != count or t["requests"] != count or t["errors"] or t["late"]):
                raise ValueError(f"{key} invalid workload")
        with key.with_suffix(".csv").open() as stream:
            jobs = list(csv.DictReader(stream))
        times = sorted(int(j["elapsed_us"]) for j in jobs if j["phase"] == "1")
        if len(jobs) != 360 or len(times) != 320 or any(j["status"] != "ok" for j in jobs):
            raise ValueError(f"{key} incomplete samples")
        p50, p99 = (times[(len(times) * p - 1) // 100] for p in (50, 99))
        if (p50, p99) != (phase["total"]["p50_us"], phase["total"]["p99_us"]):
            raise ValueError(f"{key} inconsistent percentiles")
        values[i, stack] = [p50, p99, (client["cpu"] + server["cpu"]) * 1000 / 360,
                            (client["rss"] + server["rss"]) / 2**20]
    print(app, "   LQUIC    quic-go    paired change [95% interval]")
    for k, label in enumerate(("P50 us", "P99 us", "CPU ms/job", "RSS MiB")):
        left, right = ([values[i, s][k] for i in range(10)] for s in "LQ")
        l, q, ratio, lo, hi = paired_interval(left, right, random.Random(9369))
        print(f"{label:12} {l:9.2f} {q:9.2f}   {ratio-1:+.2%} [{lo-1:+.2%}, {hi-1:+.2%}]")


def trial(out, app, i, stack):
    key = out / f"{app}-{i}-{stack}"
    print(key.name, flush=True)
    env = dict(os.environ, GOMAXPROCS="2")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        addr = f"127.0.0.1:{sock.getsockname()[1]}"
    args = ["--application", app, "--stack", stack, "--addr", addr, "--cache", "cache"]
    with key.with_suffix(".err").open("x") as err, key.with_suffix(".server").open("x") as log:
        with sp.Popen(["./launch", key.with_suffix(".srv"), "./app", "serve", *args,
                       "--cert", "local.pem", "--key", "local.key"],
                      stdout=sp.PIPE, stderr=err, text=True, env=env) as server:
            try:
                if not select.select([server.stdout], [], [], 6)[0]:
                    raise TimeoutError("server startup")
                ready = server.stdout.readline()
                log.write(ready)
                if not json.loads(ready)["ready"]:
                    raise RuntimeError("server not ready")
                with key.with_suffix(".client").open("x") as client:
                    sp.run(["./launch", key.with_suffix(".cli"), "./app", "run", *args,
                            "--ca", "local.pem", "--start", str(int(time.time()) + 2),
                            "--rate", "10", "--workers", "16", "--phases", "4:0,32:0",
                            "--samples", key.with_suffix(".csv")], stdout=client, stderr=err,
                           env=env, timeout=62, check=True)
            finally:
                pid = key.with_suffix(".srv.pid")
                if server.poll() is None:
                    if pid.exists():
                        try:
                            os.kill(int(pid.read_text()), signal.SIGTERM)
                        except ProcessLookupError:
                            pass
                    else:
                        server.terminate()
                try:
                    log.write(server.communicate(timeout=62)[0])
                except sp.TimeoutExpired:
                    server.kill()
                    raise
    row = dict(app=app, i=i, s=stack, client=json.loads(key.with_suffix(".cli.json").read_text()),
               server=json.loads(key.with_suffix(".srv.json").read_text()))
    with (out / "observations.jsonl").open("a") as stream:
        print(json.dumps(row), file=stream)
    if row["client"]["code"] or row["server"]["code"]:
        raise RuntimeError(f"{key} child exited unsuccessfully")


def run(out, app):
    if sys.platform != "linux" or ROOT == out or ROOT in out.parents:
        raise SystemExit("run on Linux with a fresh results path outside the repository")
    out.mkdir(mode=0o700)
    with tempfile.TemporaryDirectory() as work:
        os.chdir(work)
        sp.run(["go", "-C", ROOT / "experiments/canary", "build", "-mod=readonly", "-trimpath",
                "-o", Path(work) / "app", "."], check=True)
        with (out / "build.txt").open("w") as f:
            sp.run(["go", "version", "-m", "app"], stdout=f, check=True)
        sp.run(["go", "build", "-o", "launch", HERE / "testdata/launch_linux.go"], check=True)
        sp.run(["go", "-C", ROOT, "mod", "download", *(m.split("/@")[0] for m in MODULES)], check=True)
        cache = Path(sp.check_output(["go", "env", "GOMODCACHE"], text=True).strip()) / "cache/download"
        for module in MODULES:
            (Path("cache") / module).parent.mkdir(parents=True)
            for ext in ("info", "mod", "zip"):
                file = f"{module}.{ext}"
                shutil.copyfile(cache / file, Path("cache") / file)
        sp.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-keyout", "local.key", "-out", "local.pem", "-subj", "/CN=canary.lquic.test",
                "-addext", "subjectAltName=DNS:canary.lquic.test"], check=True)
        for i, stack in order():
            trial(out, app, i, stack)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("--run", choices=APPS, help="collect fresh results before summarizing")
    args = parser.parse_args()
    output = args.results.resolve()
    if args.run:
        run(output, args.run)
    summarize(output)
