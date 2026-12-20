"""Synthetic records for the offline v1.0.0 release check."""
import copy
import hashlib
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

import check_release as release


class BusinessTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.private = Path(tmp.name)
        self.sha = "a" * 40
        profile = dict(application="github.com/goproxy/goproxy", version="v0.27.0",
                       os="linux", client_host="client", server_host="server")
        self.canary = dict(profile, start=10, rollback=dict(end=40), previous="b" * 40)
        trials = []
        order = random.Random(9369)
        start = 100
        for i in range(10):
            for side in order.sample("LQ", 2):
                n = 100 if side == "Q" else 90
                usage = dict(cpu_us=n * 100, peak_rss_bytes=n * 10000, busy_ticks=n, total_ticks=200)
                trials.append(dict(round=i, side=side, start=start, end=start+60, completed=500,
                                   errors=0, verified_bytes=50000, p50_us=n, p99_us=n*4,
                                   client=usage, server=usage.copy()))
                start += 70
        self.record = dict(profile, reference="github.com/quic-go/quic-go v0.66.0",
                           jobs=500, verified_bytes=50000, seconds=60, trials=trials)

    def write(self):
        report = b"test fixture only"
        metadata = dict(self.record, sha=self.sha, report_sha256=hashlib.sha256(report).hexdigest())
        (self.private / "business.report").write_bytes(report)
        (self.private / "business.json").write_text(json.dumps(metadata))

    def check(self):
        self.write()
        return release.check_application(self.private, self.sha, self.canary)

    def test_distinct_revisions_and_application_identity(self):
        self.assertEqual(len(self.check()), 8)
        for key in ("application", "version", "os", "client_host", "server_host", "reference"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                release.application_intervals(dict(self.record, **{key: "other"}), self.canary)
        with self.assertRaisesRegex(ValueError, "candidate"):
            release.check_application(self.private, "e"*40, self.canary)
        (self.private / "business.report").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "digest"):
            release.check_application(self.private, self.sha, self.canary)

    def test_incomplete_data_does_not_qualify(self):
        rows = self.record["trials"]
        for change in (dict(completed=499), dict(errors=1), dict(verified_bytes=1),
                       dict(round=True), dict(p50_us=999), dict(end=200),
                       dict(client=dict(rows[0]["client"], total_ticks=0))):
            with self.subTest(change=change), self.assertRaises(ValueError):
                bad = [dict(rows[0], **change)] + rows[1:]
                release.application_intervals(dict(self.record, trials=bad), self.canary)
        for bad in (rows[1:], [rows[1], rows[0]] + rows[2:]):
            with self.assertRaises(ValueError):
                release.application_intervals(dict(self.record, trials=bad), self.canary)
        with self.assertRaisesRegex(ValueError, "overlaps"):
            release.application_intervals(self.record, dict(self.canary, rollback=dict(end=120)))

    def test_no_resource_or_latency_ties(self):
        for host in ("client", "server", None):
            for key in (["busy_ticks", "cpu_us", "peak_rss_bytes"] if host else ["p50_us", "p99_us"]):
                with self.subTest(host=host, key=key):
                    saved = copy.deepcopy(self.record)
                    for row in self.record["trials"]:
                        if row["side"] == "L" and row["round"] < 4:
                            sample = row[host] if host else row
                            sample[key] = sample[key] * 10 // 9
                    with self.assertRaisesRegex(ValueError, "upper bound"):
                        self.check()
                    self.record = saved

    def test_requires_corresponding_public_archive(self):
        self.write()
        with patch.object(release.evidence, "verify", return_value=self.canary), \
                patch.object(release.subprocess, "check_output", return_value="b"*40), \
                patch.object(release, "source_digest", return_value="d"*64):
            with self.assertRaisesRegex(ValueError, "incomplete matrix"):
                release.verify(self.private, self.private, self.private, self.sha)
            self.canary["previous"] = "c"*40
            with self.assertRaisesRegex(ValueError, "v0.4.0"):
                release.verify(self.private, self.private, self.private, self.sha)

    def test_no_release_with_missing_review_or_canary(self):
        self.write()
        with self.assertRaisesRegex(ValueError, "review record"):
            release.verify(self.private, self.private, self.private, self.sha)
        report = b"test fixture only"
        (self.private / "review.report").write_bytes(report)
        (self.private / "review.json").write_text(json.dumps(dict(
            sha=self.sha, report_sha256=hashlib.sha256(report).hexdigest(), reviewer="fixture",
            scope="test only", independent=True, unresolved=0, retest="not_required")))
        with self.assertRaisesRegex(ValueError, "canary record"):
            release.verify(self.private, self.private, self.private, self.sha)
