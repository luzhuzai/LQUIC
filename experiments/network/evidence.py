"""Verify a completed netprobe trial before using its measurements."""
import re


CONTROLLERS = ("newreno", "reno", "cubic", "bbr", "bbr2")


def require_int(value, minimum):
    if type(value) is not int or value < minimum:
        raise ValueError(f"expected an integer >= {minimum}, got {value!r}")


def transfer(row, sender, receiver, controller, version):
    expected = controller if sender == "L" else "quic-go-default"
    if (row["Sender"], row["Receiver"], row["Controller"]) != (sender, receiver, expected):
        raise ValueError("unexpected sender, receiver or controller")
    for name in ("Handshake", "Elapsed", "WarmElapsed", "Bytes"):
        require_int(row[name], 1)
    if row["Bytes"] % (32 << 10) or not re.fullmatch(r"[0-9a-f]{64}", row["SHA256"]):
        raise ValueError("invalid verified stream receipt")
    stats = row["Stats"]
    for name in ("Packets", "RTT", "Window", "Version"):
        require_int(stats[name], 1)
    require_int(stats["Lost"], 0)
    if stats["Version"] != {1: 1, 2: 0x6B3343CF}[version]:
        raise ValueError("negotiated a different QUIC version")


def impairment(row, delay_ms, loss, smoke):
    relay = row["Relay"]
    for name in ("Upstream", "Forwarded", "Dropped", "Downstream", "MinDelay"):
        require_int(relay[name], 0)
    if not delay_ms and not loss:
        if any(relay.values()):
            raise ValueError("unexpected relay traffic on a direct path")
        return
    if not relay["Forwarded"] or not relay["Downstream"]:
        raise ValueError("missing relay traffic")
    if relay["Forwarded"] + relay["Dropped"] != relay["Upstream"]:
        raise ValueError("inconsistent relay counters")
    if relay["MinDelay"] < delay_ms * 1_000_000:
        raise ValueError("relay forwarded a packet before its delay expired")
    if (not loss and relay["Dropped"]) or (loss and not relay["Dropped"] and not smoke):
        raise ValueError("relay drops inconsistent with requested loss")
