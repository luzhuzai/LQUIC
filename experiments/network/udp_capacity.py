"""Estimate steady UDP payload capacity from a pair of Linux sample_interface.py logs.

Each JSON line contains [unix_time, net_dev_fields, udp_snmp_counters].
Sample once per second starting just before the traffic, on synchronized
hosts. For simultaneous streams supply the shared interface logs only once.
The result is an interface-level estimate, independent of the QUIC gate.
"""
import argparse
import json
import math
from pathlib import Path


def read_samples(path):
    samples = []
    with path.open(encoding="utf-8") as src:
        for number, line in enumerate(src, 1):
            try:
                time, dev, udp = json.loads(line)
                if (type(time) not in (int, float) or not math.isfinite(time)
                        or not isinstance(dev, list) or len(dev) != 16
                        or not isinstance(udp, dict)
                        or not all(type(x) is int and x >= 0 for x in dev + list(udp.values()))):
                    raise ValueError("invalid counters or timestamp")
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{path}:{number} invalid sample") from exc
            samples.append((time, dev, udp))
    return samples


def endpoint(rows, sending):
    offset = 8 if sending else 0
    counters = ("OutDatagrams", "SndbufErrors") if sending else (
        "InDatagrams", "InErrors", "RcvbufErrors", "NoPorts")
    if any(key not in row[2] for row in rows for key in counters):
        raise ValueError("missing UDP counters")
    rates = []
    for a, b in zip(rows, rows[1:]):
        elapsed = b[0] - a[0]
        if not 0.75 <= elapsed <= 1.25:
            raise ValueError("expected consecutive one-second samples")
        if (any(b[1][j] < a[1][j] for j in range(offset, offset + 4))
                or any(b[2][key] < a[2][key] for key in counters)):
            raise ValueError("counter reset in measurement window")
        if sending and b[2]["OutDatagrams"] == a[2]["OutDatagrams"]:
            raise ValueError("idle TX interval, check duration and direction")
        rates.append((b[1][offset] - a[1][offset]) * 8e-6 / elapsed)
    first, last = rows[0], rows[-1]
    seconds = last[0] - first[0]
    size, packets, errors, drops = (
        last[1][k] - first[1][k] for k in range(offset, offset + 4))
    return dict(seconds=seconds, bytes=size, packets=packets, errors=errors,
                drops=drops, mbps=size * 8e-6 / seconds, pps=packets / seconds,
                bytes_per_packet=size / packets if packets else None,
                min_interval_mbps=min(rates), max_interval_mbps=max(rates),
                udp={key: last[2][key] - first[2][key] for key in counters})


def analyze(tx_path, rx_path, duration, payload, target_mbps, streams=1, overhead=42):
    if (duration < 13 or streams < 1 or payload <= 0 or overhead < 0
            or not math.isfinite(target_mbps) or target_mbps <= 0):
        raise ValueError("invalid duration, stream count, payload, overhead or target")
    # The sampler often outlives the test. Always drop the tail by the
    # scheduled duration, independently of how long each sampler lingered.
    start, stop = 10, duration - 1
    tx, rx = (read_samples(p)[start:stop] for p in (tx_path, rx_path))
    if min(len(tx), len(rx)) != stop - start:
        raise ValueError("incomplete measurement window")
    skew = max(abs(a[0] - b[0]) for a, b in zip(tx, rx))
    if skew > 0.25:
        raise ValueError("TX and RX sampling times differ by over 250 ms")
    sender, receiver = endpoint(tx, True), endpoint(rx, False)
    if sender["mbps"] <= 0:
        raise ValueError("no TX traffic")
    # UDP InErrors may include RcvbufErrors. Never add the counters or
    # interpret the difference in interface rates as a packet-loss count.
    efficiency = payload / (payload + overhead)
    return dict(duration_s=duration, streams=streams, payload_bytes=payload,
                overhead_bytes=overhead, first_sample=start, last_sample=stop-1,
                max_skew_s=skew, tx=sender, rx=receiver, target_mbps=target_mbps,
                rx_udp_ceiling_mbps=receiver["mbps"] * efficiency,
                required_rx_mbps=target_mbps / efficiency)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tx", type=Path, required=True, help="sender sample_interface.py JSONL")
    parser.add_argument("--rx", type=Path, required=True, help="receiver sample_interface.py JSONL")
    parser.add_argument("--duration", type=int, required=True,
                        help="scheduled traffic seconds, window is samples[10:duration-1]")
    parser.add_argument("--payload", type=int, required=True,
                        help="UDP payload bytes per packet")
    parser.add_argument("--target-mbps", type=float, required=True,
                        help="desired payload rate in decimal Mbit/s, before QUIC overhead")
    parser.add_argument("--overhead", type=int, default=42,
                        help="interface bytes per datagram beyond UDP payload")
    parser.add_argument("--streams", type=int, default=1,
                        help="simultaneous flows for labeling only, totals already aggregate")
    args = parser.parse_args()
    try:
        result = analyze(args.tx, args.rx, args.duration, args.payload, args.target_mbps,
                         args.streams, args.overhead)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    print(json.dumps(result, indent=2, sort_keys=True, allow_nan=False))


if __name__ == "__main__":
    main()
