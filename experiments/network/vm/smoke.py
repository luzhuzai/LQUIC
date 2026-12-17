"""Make a fixed guest workload, then verify both Linux kernel identities and every upload."""
import argparse
import json
import shlex
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import matrix
from evidence import impairment, transfer
from paired import check_linux_hosts, opposite


def trials():
    for label, interop, settings in matrix.cases(25, .01):
        for sender in "LQ":
            peer = opposite(sender) if interop else sender
            yield label, sender, peer, settings


def commands():
    print("#!/bin/sh\nset -eu")
    for label, sender, peer, settings in trials():
        print("echo CASE", label, sender)
        print(shlex.join(["/netprobe", "-side", sender, "-peer", peer, "-addr",
                          "192.0.2.2:" + ("4433" if peer == "L" else "4434"),
                          "-cert", "/cert", "-name", "probe.test",
                          "-version", str(settings["version"]), "-cc", settings["cc"],
                          "-delay", f'{settings["delay_ms"]}ms', "-loss", str(settings["loss"]),
                          "-seed", "9369", "-warm", "25ms", "-duration", "50ms", "-timeout", "30s"]))
    print("echo VERIFIED_END")


def verify(log, revision):
    lines = log.read_text(errors="replace").splitlines()
    records = [line for line in lines if line.startswith(("CASE ", "{", "VERIFIED_END"))]
    expected = list(trials())
    if len(records) != 2 * len(expected) + 1 or records[-1] != "VERIFIED_END":
        raise ValueError("incomplete guest log")
    endpoints = None
    for i, (label, sender, peer, settings) in enumerate(expected):
        if records[2*i] != f"CASE {label} {sender}":
            raise ValueError(f"unexpected trial at {i}")
        row = json.loads(records[2*i+1])
        transfer(row, sender, peer, settings["cc"], settings["version"])
        impairment(row, settings["delay_ms"], settings["loss"], True)
        machines = row["Client"], row["Server"]
        if endpoints is None:
            endpoints = machines
        if machines != endpoints:
            raise ValueError("guest identity changed during the run")
        check_linux_hosts(row, revision)
    print(f"{len(expected)} verified uploads across two Linux guests on one runner. Smoke only.")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--log", type=Path)
    p.add_argument("--revision")
    a = p.parse_args()
    if a.log and a.revision:
        verify(a.log, a.revision)
    elif a.log or a.revision:
        p.error("provide both --log and --revision to verify a run")
    else:
        commands()
