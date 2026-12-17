"""Check local, private release records. This cannot authorize a release."""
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
        limit = 65536 if name == "api" else 16 * 1024 * 1024
        report = read(directory, name + ".report", limit)
        require(obj["report_sha256"] == hashlib.sha256(report).hexdigest(), "digest mismatch")
        return obj, report
    except Invalid as exc:
        raise Invalid(name + " record: " + str(exc)) from None
    except (OSError, ValueError, RecursionError):
        raise Invalid("unreadable or malformed " + name + " record") from None


def window(obj):
    start, end = count(obj, "start", 1), count(obj, "end", 1)
    require(start < end <= time.time(), "invalid observation window")
    return end


def sample(obj, sha):
    fields(obj, "sha requests completed errors p50_us p99_us")
    require(obj["sha"] == sha, "wrong traffic revision")
    requests = count(obj, "requests", 1)
    require(count(obj, "completed", 1) <= requests and count(obj, "errors") <= requests,
            "invalid request counts")
    require(count(obj, "p50_us") <= count(obj, "p99_us"), "invalid latency percentiles")
    return requests


def rollout(obj, sha, canary):
    previous = commit(obj["previous"])
    require(previous != sha, "no change of revision")
    end = window(obj)
    requests = sample(obj["candidate"], sha)
    if canary:
        control = sample(obj["control"], previous)
        require(requests + control == count(obj, "eligible"), "incomplete cohort accounting")
    rollback = obj["rollback"]
    fields(rollback, "start end restored candidate_requests")
    window(rollback)
    require(rollback["start"] >= end and count(rollback, "candidate_requests") == 0,
            "invalid rollback window or residual candidate traffic")
    sample(rollback["restored"], previous)


def check_api(data, sha, baseline, parent):
    lines = data.decode("utf-8").splitlines()
    expected = {baseline, parent}
    require(sha not in expected and len(lines) == 2 * len(expected), "wrong API baseline count")
    candidate_packages = set()
    for i in range(0, len(lines), 2):
        match = re.fullmatch(r"Comparing ([0-9a-f]{40}) with " + sha, lines[i])
        require(match and match[1] in expected, "unexpected API comparison")
        expected.remove(match[1])
        summary = re.fullmatch(r"Public Go API: [1-9][0-9]* baseline packages, "
                               r"([1-9][0-9]*) candidate packages, 0 incompatible changes", lines[i + 1])
        require(summary, "missing or incompatible API result")
        candidate_packages.add(summary[1])
    require(len(candidate_packages) == 1, "inconsistent API candidate package counts")


def deployment_record(directory, name, sha, extra):
    obj, _ = record(directory, name, sha, "owner authorization objectives_met start end candidate " + extra)
    reference(obj, "owner")
    reference(obj, "authorization")
    require(obj["objectives_met"] is True, name + " objectives not met")
    return obj


def check(directory, milestone, sha, baseline, parent):
    commit(sha)
    if milestone == "v1.0.0":
        commit(baseline)
        commit(parent)
    review, _ = record(directory, "review", sha, "reviewer independent scope unresolved retest")
    reference(review, "reviewer")
    reference(review, "scope")
    require(review["independent"] is True, "independence not recorded")
    require(review["retest"] in ("passed", "not_required"), "retest incomplete")
    findings = count(review, "unresolved")

    canary = deployment_record(directory, "canary", sha, "previous control eligible rollback cohort")
    reference(canary, "cohort")
    rollout(canary, sha, True)

    if milestone == "v1.0.0":
        prod = deployment_record(directory, "production", sha, "drill")
        window(prod)
        sample(prod["candidate"], sha)
        fields(prod["drill"], "previous start end candidate rollback")
        rollout(prod["drill"], sha, False)

        policy, _ = record(directory, "maintenance", sha, "maintainer security_owner support_policy")
        for key in ("maintainer", "security_owner", "support_policy"):
            reference(policy, key)
        api, report = record(directory, "api", sha, "reviewer")
        reference(api, "reviewer")
        check_api(report, sha, baseline, parent)
    return findings


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory")
    p.add_argument("--milestone", choices=("v0.5.0", "v1.0.0"), required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--api-baseline")
    p.add_argument("--parent")
    args = p.parse_args()
    result = dict(milestone=args.milestone, human_review_required=True)
    try:
        directory = os.open(args.directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            findings = check(directory, args.milestone, args.sha, args.api_baseline, args.parent)
        finally:
            os.close(directory)
    except (OSError, ValueError) as exc:
        result["error"] = str(exc) if isinstance(exc, Invalid) else "unreadable evidence"
        print(json.dumps(result), file=sys.stderr)
        return 1
    print(json.dumps(dict(result, sha=args.sha, records_consistent=True, unresolved=findings)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
