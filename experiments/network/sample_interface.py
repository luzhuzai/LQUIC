"""Sample one Linux interface and host UDP counters once a second as JSONL."""
import argparse
import json
import time
from pathlib import Path


def snapshot(interface, root=Path("/proc/net")):
    for line in (root / "dev").read_text().splitlines():
        name, sep, counters = line.rpartition(":")
        if sep and name.strip() == interface:
            fields = [int(x) for x in counters.split()]
            if len(fields) != 16:
                raise ValueError("expected 16 interface counters")
            break
    else:
        raise ValueError(f"missing interface {interface!r}")
    rows = [line.split()[1:] for line in (root / "snmp").read_text().splitlines()
            if line.startswith("Udp:")]
    if len(rows) != 2 or len(rows[0]) != len(rows[1]):
        raise ValueError("invalid UDP counters")
    return fields, dict(zip(rows[0], map(int, rows[1])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("interface")
    parser.add_argument("--seconds", type=int, required=True)
    parser.add_argument("--start", type=int, help="first sample, Unix epoch seconds")
    args = parser.parse_args()
    if args.seconds < 1:
        parser.error("seconds must be positive")
    start = time.time() if args.start is None else args.start
    for index in range(args.seconds + 1):
        deadline = start + index
        time.sleep(max(0, deadline - time.time()))
        if time.time() > deadline + 0.25:
            parser.error("missed sampling deadline")
        try:
            fields, udp = snapshot(args.interface)
        except (ValueError, OSError) as exc:
            parser.error(str(exc))
        print(json.dumps([time.time(), fields, udp]), flush=True)


if __name__ == "__main__":
    main()
