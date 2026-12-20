"""Coordinate the two pre-provisioned Linux hosts over SSH. Preserve all attempts."""
import argparse
import ipaddress
import json
from pathlib import Path
import random
import shlex
import subprocess
import time


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def run(args, folder, stack, phases, watches, canary=False):
    folder.mkdir()
    start = int(time.time()) + 5
    end = start + sum(int(p.split(":")[0]) for p in phases.split(","))
    base = f"{args.addr}:4433"
    alternate = f"{args.addr}:4434"
    jobs = [("control", args.server, base)] if canary else []
    jobs.extend([("candidate", args.server, alternate if canary else base), ("client", args.client, base)])
    processes = {}
    for role, host, address in jobs:
        cmd = ["python3", "-B", "observe.py", role, "--stack", stack, "--addr", address,
               "--start", str(start), "--rate", str(args.rate), "--phases", phases]
        if role == "client" and canary:
            cmd += ["--candidate", alternate]
        windows = watches[:1] if canary and role == "candidate" else watches
        for w in windows:
            cmd += ["--watch", w]
        remote = "cd " + shlex.quote(args.directory) + " && " + shlex.join(cmd)
        with (folder / (role + ".json")).open("xb") as out, (folder / (role + ".log")).open("xb") as log:
            processes[role] = subprocess.Popen(
                ["ssh", "-F", args.config, "-oBatchMode=yes", "--", host, remote], stdout=out, stderr=log)
    failed = []
    for role, proc in processes.items():
        try:
            code = proc.wait(timeout=max(2, end+25-time.time()))
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            code = -1
        if code:
            failed.append(role)
    check(not failed, "failed roles in " + folder.name + ": " + ", ".join(failed))
    records = {k: json.loads((folder / (k+".json")).read_text()) for k in processes}
    for role, data in records.items():
        check(data["exit"] == 0 and data["role"] == role, "incorrect role or exit")
        windows = watches[:1] if canary and role == "candidate" else watches
        check(len(data["samples"]) == len(windows), "missing measurements")
        for window, sample in zip(windows, data["samples"]):
            offset, duration = map(int, window.split(":"))
            check((sample["start"], sample["end"]) == (start+offset, start+offset+duration),
                  "measurement window mismatch")
    client, server = records["client"], records["candidate"]
    check(client["host"] != server["host"] and client["binary"] == server["binary"], "hosts or binaries")
    if canary:
        check(records["control"]["binary"] != server["binary"] and
              records["control"]["host"] == server["host"], "no distinct control on server")
    counts = {"control": 0, "candidate": 0}
    check(len(client["output"]) == len(phases.split(",")), "missing phase")
    at = start
    for spec, phase in zip(phases.split(","), client["output"]):
        seconds, percent = map(int, spec.split(":"))
        check((phase["start"], phase["end"], phase["percent"]) == (at, at+seconds, percent), "phase mismatch")
        at += seconds
        check(phase["protocol"] == "h3" and phase["stack"] == stack, "wrong protocol")
        total = phase["total"]
        check(total["requests"] == total["completed"] == seconds * args.rate and
              total["errors"] == total["late"] == 0 and total["verified_bytes"] > 0, "incomplete work")
        for group in counts:
            counts[group] += phase[group]["completed"] * 3
    for role in ("control", "candidate") if canary else ("candidate",):
        ready, result = records[role]["output"]
        expected = counts[role] if canary else counts["control"]
        check(ready["ready"] and result["stack"] == stack and result["protocol"] == "h3" and
              result["requests"] == sum(result["seconds"].values()) == expected, "server receipts mismatch")
    if canary:
        rollback = client["output"][-1]
        check(rollback["candidate"]["requests"] == 0 and rollback["control"]["completed"] > 0 and
              max(map(int, server["output"][-1]["seconds"])) < rollback["start"], "rollback failed")
    print(folder.name, stack, [(x["percent"], x["total"]["completed"], x["total"]["p99_us"])
                                 for x in client["output"]], flush=True)
    return records


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("pilot", "canary", "paired"))
    p.add_argument("output", type=Path)
    p.add_argument("--config", required=True)
    p.add_argument("--client", required=True)
    p.add_argument("--server", required=True)
    p.add_argument("--directory", required=True)
    p.add_argument("--addr", type=ipaddress.IPv4Address, required=True)
    p.add_argument("--rate", type=int, required=True)
    args = p.parse_args()
    check(args.addr.is_private and not args.addr.is_loopback and args.rate > 0, "use a private test network")
    args.output.mkdir(parents=True)
    if args.mode == "paired":
        order = random.Random(9369)
        for i in range(10):
            for side in order.sample("LQ", 2):
                run(args, args.output / f"{i}-{side}", side, "10:0,60:0", ["10:60"])
    elif args.mode == "canary":
        run(args, args.output / "canary", "L", "10:10,60:50,5:0,60:0", ["10:60", "75:60"], True)
    else:
        run(args, args.output / "pilot", "L", "5:10,10:50,3:0,10:0", ["5:10", "18:10"], True)


if __name__ == "__main__":
    main()
