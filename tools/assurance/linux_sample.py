"""Sample one Linux application process and host over a scheduled trial."""
import argparse
import json
import os
import sys
import time


NS = 1_000_000_000
PERIOD = NS // 10  # Ten RSS samples per second, independently of CPU tick rate.


# Older enterprise Linux installs can have Python 3.6 on the remote hosts.
def wall_ns():
    return time.time_ns() if hasattr(time, "time_ns") else round(time.time() * NS)


def monotonic_ns():
    return time.monotonic_ns() if hasattr(time, "monotonic_ns") else round(time.monotonic() * NS)


def process(stream, pid):
    stream.seek(0)
    # comm may contain spaces, parentheses, newlines or non-UTF-8 bytes.
    name, _, tail = stream.read().rpartition(b") ")
    fields = tail.split()  # starts at field 3 (state)
    if not name.startswith(f"{pid} (".encode()) or len(fields) < 22 or fields[0] not in (b"R", b"S", b"D"):
        raise ValueError("missing or inactive process")
    user, system, birth, rss = (int(fields[i]) for i in (11, 12, 19, 21))
    if min(user, system, birth) < 0 or rss <= 0:
        raise ValueError("invalid process counters")
    return birth, user, system, rss


def machine(stream):
    stream.seek(0)
    lines = stream.read().splitlines()
    header = lines[0].split() if lines else []
    if len(header) < 9 or header[0] != b"cpu":
        raise ValueError("missing host counters")
    # The first eight counters already include guest and guest_nice.
    ticks = tuple(map(int, header[1:9]))
    cpus = tuple(line.partition(b" ")[0] for line in lines[1:] if line.startswith(b"cpu"))
    if (min(ticks) < 0 or not cpus or len(set(cpus)) != len(cpus)
            or not all(cpu[3:].isdigit() for cpu in cpus)):
        raise ValueError("invalid host counters")
    return cpus, ticks


def sample(pid, start, seconds, *, keep_series=False):
    if min(pid, start, seconds) <= 0:
        raise ValueError("expected positive PID, start and duration")
    ticks_per_sec = os.sysconf("SC_CLK_TCK")
    page_size = os.sysconf("SC_PAGE_SIZE")
    if min(ticks_per_sec, page_size) <= 0:
        raise ValueError("missing system units")

    # Keep the original procfs file open so PID reuse cannot redirect reads.
    with open(f"/proc/{pid}/stat", "rb") as proc, open("/proc/stat", "rb") as host:
        birth, user, system, _ = process(proc, pid)
        delay = start * NS - wall_ns()
        if delay < 0:
            raise ValueError("start must be in the future")
        origin = monotonic_ns() + delay
        peak = 0
        timeline = []
        for offset in range(0, seconds * NS + 1, PERIOD):
            deadline = origin + offset
            remaining = deadline - monotonic_ns()
            while remaining > 0:
                # A long relative sleep on a guest can drift tens of ms
                # before rollback starts. Recheck the absolute deadline
                # without changing the start time or the 50 ms limit.
                time.sleep(min(remaining, NS) / NS)
                remaining = deadline - monotonic_ns()
            identity, u, s, rss = process(proc, pid)
            cpus, ticks = machine(host)
            elapsed = monotonic_ns() - origin
            wall_error = wall_ns() - (start * NS + offset)
            if not 0 <= elapsed - offset < PERIOD // 2 or abs(wall_error) >= PERIOD // 2:
                raise ValueError("missed sample at %d ns (monotonic %+d ns, wall %+d ns)"
                                 % (offset, elapsed - offset, wall_error))
            if identity != birth or u < user or s < system:
                raise ValueError("process changed")
            if offset == 0:
                initial_cpus, initial_ticks, initial_cpu = cpus, ticks, u + s
            elif (cpus != initial_cpus or ticks == previous
                  or any(a < b for a, b in zip(ticks, previous))):
                raise ValueError("CPU topology or counters changed unexpectedly")
            peak = max(peak, rss)
            if keep_series:
                absolute = sum(ticks)
                timeline.append([elapsed, u + s, rss * page_size,
                                 absolute - ticks[3] - ticks[4], absolute])
            user, system, previous = u, s, ticks

    delta = [a - b for a, b in zip(ticks, initial_ticks)]
    total = sum(delta)
    busy = total - delta[3] - delta[4]
    cpu_us = (user + system - initial_cpu) * 1_000_000 // ticks_per_sec
    if min(cpu_us, busy) <= 0:
        raise ValueError("no measured work")
    usage = dict(cpu_us=cpu_us, peak_rss_bytes=peak * page_size, busy_ticks=busy, total_ticks=total)
    result = dict(start=start, end=start + seconds, host=usage)
    if keep_series:
        result.update(ticks_per_sec=ticks_per_sec, timeline=timeline)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, required=True)
    parser.add_argument("--start", type=int, required=True, help="future Unix second shared by both hosts")
    parser.add_argument("--seconds", type=int, required=True)
    args = parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux procfs required")
    try:
        result = sample(args.pid, args.start, args.seconds)
    except (OSError, ValueError, OverflowError, KeyboardInterrupt):
        parser.error("incomplete Linux sample, discard this trial")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
