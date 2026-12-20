"""Check private v1.0.0 security review and two-host canary records offline."""
import argparse
import hashlib
import json
import os
import re
import stat
import sys
import time


class Invalid(ValueError):
    """Messages contain only fixed field names and diagnostics."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def fields(obj, names):
    expected = names.split()
    require(type(obj) is dict and obj.keys() == set(expected), "expected fields " + names)


def reference(obj, key):
    value = obj[key]
    require(isinstance(value, str) and value.strip(), "missing " + key)


def count(obj, key, minimum=0):
    n = obj[key]
    require(type(n) is int and minimum <= n < 2**64, "invalid " + key)
    return n


def commit(sha):
    require(isinstance(sha, str) and re.fullmatch("[0-9a-f]{40}", sha) and sha != "0" * 40,
            "expected full commit ID")
    return sha


def unique(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj), "duplicate JSON field")
    return obj


def read(directory, name, limit):
    # Read only fixed filenames. Nonblocking opens also prevent a FIFO hanging the check.
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as f:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "expected regular file")
        data = f.read(limit + 1)
    require(0 < len(data) <= limit, "empty or oversized file")
    return data


def record(directory, name, sha, keys):
    try:
        raw = read(directory, name + ".json", 65536)
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        fields(obj, "sha report_sha256 " + keys)
        require(obj["sha"] == sha, "wrong candidate")
        report = read(directory, name + ".report", 16 * 1024 * 1024)
        require(report.strip(), "empty report")
        require(obj["report_sha256"] == hashlib.sha256(report).hexdigest(), "digest mismatch")
        return obj
    except Invalid as exc:
        raise Invalid(name + " record: " + str(exc)) from None
    except (OSError, ValueError, RecursionError):
        raise Invalid("unreadable or malformed " + name + " record") from None


def window(obj):
    start, end = count(obj, "start", 1), count(obj, "end", 1)
    require(start < end <= time.time(), "invalid observation window")
    return end


def sample(obj, sha, observation):
    fields(obj, "sha start end requests completed errors p50_us p99_us cpu_us peak_rss_bytes")
    require(obj["sha"] == sha, "wrong traffic revision")
    require(count(obj, "start") == observation["start"] and count(obj, "end") == observation["end"],
            "monitoring window mismatch")
    requests = count(obj, "requests", 1)
    completed = count(obj, "completed", 1)
    require(completed <= requests and requests - completed <= count(obj, "errors") < requests,
            "invalid request counts")
    require(count(obj, "p50_us", 1) <= count(obj, "p99_us", 1), "invalid latency percentiles")
    count(obj, "cpu_us", 1)
    count(obj, "peak_rss_bytes", 1)
    return requests


def rollout(obj, sha):
    for key in ("owner", "authorization", "cohort", "application", "version", "client_host", "server_host"):
        reference(obj, key)
    require(obj["objectives_met"] is True, "canary objectives not met")
    require(obj["os"] == "linux", "expected Linux hosts")
    require(obj["client_host"].strip().casefold() != obj["server_host"].strip().casefold(),
            "expected distinct client and server hosts")
    require(re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:/[A-Za-z0-9._-]+)+", obj["application"]),
            "expected an open-source project path")
    require(obj["version"].strip().lower() not in {"latest", "main", "master"}, "expected a pinned version")
    previous = commit(obj["previous"])
    require(previous != sha, "no change of revision")
    end = window(obj)
    requests = sample(obj["candidate"], sha, obj)
    control = sample(obj["control"], previous, obj)
    require(requests + control == count(obj, "eligible"), "incomplete cohort accounting")
    rollback = obj["rollback"]
    fields(rollback, "start end restored candidate_requests")
    window(rollback)
    require(rollback["start"] >= end and count(rollback, "candidate_requests") == 0,
            "invalid rollback window or residual candidate traffic")
    sample(rollback["restored"], previous, rollback)


def check(directory, sha):
    review = record(directory, "review", sha, "reviewer independent scope unresolved retest")
    reference(review, "reviewer")
    reference(review, "scope")
    require(review["independent"] is True, "independence not recorded")
    require(review["retest"] in ("passed", "not_required"), "retest incomplete")
    require(count(review, "unresolved") == 0, "unresolved security findings")

    canary = record(directory, "canary", sha,
                    "owner authorization objectives_met cohort application version os client_host server_host "
                    "previous start end eligible candidate control rollback")
    rollout(canary, sha)
    return canary


def verify(directory, sha):
    """Return the private canary metadata for cross-checks. Raise Invalid on failure."""
    commit(sha)
    try:
        fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            return check(fd, sha)
        finally:
            os.close(fd)
    except Invalid:
        raise
    except (OSError, ValueError):
        raise Invalid("unreadable evidence") from None


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory")
    p.add_argument("--milestone", choices=("v1.0.0",), default="v1.0.0")
    p.add_argument("--sha", required=True)
    args = p.parse_args()
    result = dict(milestone=args.milestone, human_review_required=True)
    try:
        verify(args.directory, args.sha)
    except Invalid as exc:
        result["error"] = str(exc)
        print(json.dumps(result), file=sys.stderr)
        return 1
    print(json.dumps(dict(result, sha=args.sha, records_consistent=True, unresolved=0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
