"""Single-host Linux preflight. Never produces a release performance verdict."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time

from evidence import impairment, require_int, transfer


SRC, DST = "192.0.2.1", "192.0.2.2"
MAC1, MAC2 = "02:00:00:00:00:01", "02:00:00:00:00:02"
DELAY_MS, LOSS = 5, "2%"
NS = ["sudo", "-n", "ip", "netns", "exec"]
CASES = [("L", "L", cc) for cc in ("newreno", "cubic", "bbr", "bbr2")]
CASES += [("L", "Q", "cubic"), ("Q", "L", "quic-go-default")]


def run(*args):
    return subprocess.check_output(args, text=True)


def link(ns, dev, addr, mac, peer, peer_mac):
    ip = ["sudo", "-n", "ip", "-n", ns]
    run(*ip, "link", "set", "lo", "up")
    run(*ip, "link", "set", "dev", dev, "address", mac, "addrgenmode", "none")
    run(*ip, "addr", "add", addr+"/30", "dev", dev)
    run(*ip, "link", "set", "dev", dev, "up")
    run(*ip, "neigh", "replace", peer, "lladdr", peer_mac, "nud", "permanent", "dev", dev)
    # Avoid batching many datagrams into one loss decision at the qdisc.
    run(*NS, ns, "ethtool", "-K", dev, "gro", "off", "gso", "off", "tso", "off")
    run(*NS, ns, "tc", "qdisc", "add", "dev", dev, "root", "netem",
        "limit", "10000", "delay", f"{DELAY_MS}ms", "loss", LOSS)


def topology(stack):
    # Create both veth ends inside the first new namespace. Neither ever
    # appears on a host interface or acquires a default route.
    a, b = ("lquic-"+secrets.token_hex(6) for _ in range(2))
    for ns in (a, b):
        run("sudo", "-n", "ip", "netns", "add", ns)
        stack.callback(run, "sudo", "-n", "ip", "netns", "del", ns)
    ip = ["sudo", "-n", "ip", "-n", a]
    run(*ip, "link", "add", "name", "lqout", "type", "veth", "peer", "name", "lqin")
    run(*ip, "link", "set", "dev", "lqin", "netns", b)
    link(a, "lqout", SRC, MAC1, DST, MAC2)
    link(b, "lqin", DST, MAC2, SRC, MAC1)
    return a, b


def counters(ns, dev):
    rows = json.loads(run(*NS, ns, "tc", "-j", "-s", "qdisc", "show", "dev", dev))
    entry, = [r for r in rows if r["kind"] == "netem" and r.get("root")]
    return entry


def probe(ns, seconds, binary, cert, version):
    # Only network setup needs privilege. Drop it before executing repository code.
    return [*NS, ns, "setpriv", "--reuid", str(os.getuid()), "--regid", str(os.getgid()),
            "--clear-groups", "--no-new-privs", "timeout", "-k", "2s", f"{seconds}s",
            str(binary), "-cert", str(cert), "-version", str(version), "-addr", DST+":4433"]


def stop_listener(ns, process):
    try:
        # Only signal processes owned by this user in the test namespace.
        for pid in run("sudo", "-n", "ip", "netns", "pids", ns).split():
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(int(pid), signal.SIGTERM)
    finally:
        process.wait(timeout=5)


def check(case, version, row, before, after):
    transfer(row, *case, version)
    impairment(row, 0, 0, False)
    if (not row["Client"]["BootHash"] or row["Client"]["BootHash"] != row["Server"]["BootHash"]
            or any(row[x]["OS"] != "linux" for x in ("Client", "Server"))):
        raise ValueError("expected two namespaces on one Linux kernel")
    require_int(row["WarmElapsed"], 1_000_000_000)
    require_int(row["Elapsed"], 5_000_000_000)
    require_int(row["Stats"]["Lost"], 1)
    # Allow 20 percent tolerance on the expected 10 ms minimum RTT.
    require_int(row["Stats"]["RTT"], DELAY_MS * 2 * 800_000)
    for direction in ("upload", "return"):
        for metric in ("packets", "drops"):
            if after[direction][metric] <= before[direction][metric]:
                raise ValueError(f"no {direction} netem {metric} observed")


def trial(args, case, cert, key):
    sender, receiver, cc = case
    name = "-".join(case)
    print(f"Starting {name} v{args.version}", flush=True)
    with contextlib.ExitStack() as stack:
        a, b = topology(stack)
        log = args.out / (name + ".log")
        out = stack.enter_context(log.open("x"))
        listener = probe(b, 60, args.binary, cert, args.version) + [
            "-serve", "-key", str(key), "-side", receiver]
        if receiver == "L":
            listener += ["-handshake-qlog", str(args.out / (name + "-server.sqlog"))]
        process = subprocess.Popen(listener, stdout=out, stderr=subprocess.STDOUT)
        stack.callback(stop_listener, b, process)
        deadline = time.monotonic()+5
        while "listening on " not in log.read_text():
            if process.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError(f"receiver startup failed: {log.read_text()}")
            time.sleep(.05)

        def snapshot():
            return {"upload": counters(a, "lqout"), "return": counters(b, "lqin")}

        cmd = probe(a, 45, args.binary, cert, args.version) + [
            "-side", sender, "-peer", receiver, "-name", "probe.test",
            "-warm=1s", "-duration=5s", "-timeout=40s"]
        if sender == "L":
            cmd += ["-cc", cc, "-handshake-qlog", str(args.out / (name + "-client.sqlog"))]
        before = snapshot()
        result = subprocess.run(cmd, capture_output=True, text=True)
        after = snapshot()
        row = json.loads(result.stdout) if not result.returncode else None
        evidence = dict(scope="single-host Linux preflight", case=case, version=args.version,
                        delay_ms_each_way=DELAY_MS, loss_each_way=LOSS,
                        before=before, after=after, trial=row, exit=result.returncode,
                        stderr=result.stderr)
        (args.out / (name+".json")).write_text(json.dumps(evidence, indent=2))
        if result.returncode or process.poll() is not None:
            raise RuntimeError(f"trial failed: {result.stderr} {log.read_text()}")
        check(case, args.version, row, before, after)
        print(f"{name} verified {row['Bytes']} bytes, RTT {row['Stats']['RTT']/1e6:.1f} ms, "
              f"declared losses {row['Stats']['Lost']}", flush=True)


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--version", type=int, choices=[1, 2], required=True)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    if sys.platform != "linux" or os.getuid() == 0:
        parser.error("run as a non-root user with passwordless sudo on a disposable Linux runner")
    args.binary = args.binary.resolve(strict=True)
    args.out.mkdir(parents=True)
    signal.signal(signal.SIGTERM, interrupted)
    with tempfile.TemporaryDirectory() as private:
        cert, key = Path(private)/"cert.pem", Path(private)/"key.pem"
        run("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
            "-subj", "/CN=probe.test", "-addext", "subjectAltName=DNS:probe.test",
            "-out", str(cert), "-keyout", str(key))
        for case in CASES:
            trial(args, case, cert, key)
    print("Single-host preflight only. No two-host or performance verdict.")


if __name__ == "__main__":
    main()
