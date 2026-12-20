"""Run inside one private test directory on a Linux canary host (Python 3.6+)."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

from linux_sample import sample


def fingerprint(binary):
    return hashlib.sha256(Path(binary).read_bytes()).hexdigest()


def invoke(args):
    server = args.role != "client"
    binary = "./stable" if args.role == "control" else "./current"
    phases = [tuple(map(int, p.split(":"))) for p in args.phases.split(",")]
    end = args.start + sum(d for d, _ in phases)
    windows = [(args.start + offset, length)
               for offset, length in (map(int, w.split(":")) for w in args.watch)]
    if (not windows or any(n < 1 or start < args.start or start + n > end for start, n in windows)
            or time.time() >= args.start or end - time.time() > 3600):
        raise ValueError("bad measurement window")
    command = [binary, "serve" if server else "run", "--stack", args.stack,
               "--cache", "cache", "--addr", args.addr, "--application", args.application]
    if server:
        command.extend(["--cert", "tls.pem", "--key", "tls.key"])
    else:
        samples = Path("samples-%d.csv" % args.start)
        command.extend(["--ca", "tls.pem", "--samples", str(samples), "--rate", str(args.rate), "--phases", args.phases,
                        "--start", str(args.start)])
        if args.saturate:
            command.append("--saturate")
        if args.candidate:
            command.extend(["--candidate", args.candidate])
    result = dict(role=args.role, application=args.application, binary=fingerprint(binary),
                  host=fingerprint("/proc/sys/kernel/random/boot_id"))
    with subprocess.Popen(command, stdout=subprocess.PIPE, env=dict(os.environ, GOMAXPROCS="2")) as proc:
        try:
            with ThreadPoolExecutor(max_workers=len(windows)) as pool:
                futures = [pool.submit(sample, proc.pid, start, length, keep_series=True)
                           for start, length in windows]
                if server:
                    # Drain after the final counter reading, while the client is
                    # still listening for GOAWAY and can acknowledge delivery.
                    while time.time() < end + (6 if args.saturate else 0.5):
                        if proc.poll() is not None:
                            raise RuntimeError("listener stopped early")
                        time.sleep(0.1)
                    proc.terminate()
                output, _ = proc.communicate(timeout=max(10, end + 16 - time.time()))
                result["output"] = [json.loads(line.decode()) for line in output.splitlines()]
                result["exit"] = proc.returncode
                if not server and samples.is_file():
                    result["samples_csv"] = samples.read_text()
                result["samples"] = []
                for f in futures:
                    if f.exception():
                        result["sampling_error"] = str(f.exception())
                    else:
                        result["samples"].append(f.result())
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    print(json.dumps(result))
    return int(result["exit"] != 0 or "sampling_error" in result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=["control", "candidate", "client"])
    parser.add_argument("--application", choices=["goproxy", "go-containerregistry"], required=True)
    parser.add_argument("--saturate", action="store_true")
    parser.add_argument("--stack", choices=["L", "Q"], required=True)
    parser.add_argument("--addr", required=True)
    parser.add_argument("--candidate")
    parser.add_argument("--start", type=int, required=True)
    parser.add_argument("--rate", type=int, required=True)
    parser.add_argument("--phases", required=True)
    parser.add_argument("--watch", action="append", required=True, help="start offset:duration in seconds")
    sys.exit(invoke(parser.parse_args()))
