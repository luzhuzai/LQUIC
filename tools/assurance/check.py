"""Check the shared v1.0.0 review and both two-host canaries offline."""
import argparse
from contextlib import contextmanager
import hashlib
import json
import os
import re
import stat
import sys
import time

APPLICATIONS = {
    "goproxy": "github.com/goproxy/goproxy",
    "go-containerregistry": "github.com/google/go-containerregistry",
}
WARMUP_SECONDS = 10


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
    return record_with_report(directory, name, sha, keys)[0]


def record_with_report(directory, name, sha, keys):
    """Return the envelope and the exact report bytes checked against its digest."""
    try:
        raw = read(directory, name + ".json", 65536)
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        fields(obj, "sha report_sha256 " + keys)
        require(obj["sha"] == sha, "wrong candidate")
        report = read(directory, name + ".report", 16 * 1024 * 1024)
        require(report.strip(), "empty report")
        require(obj["report_sha256"] == hashlib.sha256(report).hexdigest(), "digest mismatch")
        return obj, report
    except Invalid as exc:
        raise Invalid(name + " record: " + str(exc)) from None
    except (OSError, ValueError, RecursionError):
        raise Invalid("unreadable or malformed " + name + " record") from None


@contextmanager
def directory_fd(path, parent=None):
    """Open each private directory relative to its verified parent."""
    try:
        fd = os.open(path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY, dir_fd=parent)
    except (OSError, ValueError):
        raise Invalid("missing or unreadable private evidence directory") from None
    try:
        yield fd
    except OSError:
        raise Invalid("unreadable private evidence") from None
    finally:
        os.close(fd)


def disjoint(windows):
    ordered = sorted(windows)
    for (_, end), (start, _) in zip(ordered, ordered[1:]):
        require(end <= start, "overlapping evidence windows on shared hosts")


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


def canary_window(canary):
    # Include warm-up, the switch to the prior build and rollback.
    return canary["start"] - WARMUP_SECONDS, canary["rollback"]["end"]


def check(directory, sha):
    review = record(directory, "review", sha, "reviewer independent scope unresolved retest")
    reference(review, "reviewer")
    reference(review, "scope")
    require(review["independent"] is True, "independence not recorded")
    require(review["retest"] in ("passed", "not_required"), "retest incomplete")
    require(count(review, "unresolved") == 0, "unresolved security findings")

    canaries = {}
    for name, project in APPLICATIONS.items():
        with directory_fd(name, directory) as child:
            require({"review.json", "review.report"}.isdisjoint(os.listdir(child)),
                    "use only the shared review in the private root")
            canary = record(child, "canary", sha,
                            "owner authorization objectives_met cohort application version os client_host server_host "
                            "previous start end eligible candidate control rollback")
        rollout(canary, sha)
        require(canary["application"] == project, "wrong application for " + name)
        if canaries:
            first = next(iter(canaries.values()))
            require(all(canary[k] == first[k] for k in ("client_host", "server_host", "previous")),
                    "canaries must share both Linux hosts and the control revision")
        canaries[name] = canary
    disjoint(canary_window(c) for c in canaries.values())
    return canaries


def verify(directory, sha):
    """Return both private canaries keyed by project. Raise Invalid on failure."""
    commit(sha)
    with directory_fd(directory) as fd:
        return check(fd, sha)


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
