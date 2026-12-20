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
                n = 100 if side == "Q" else 95
                usage = dict(cpu_us=n * 100, peak_rss_bytes=n * 10000, busy_ticks=n, total_ticks=200)
                trials.append(dict(round=i, side=side, start=start, end=start+60, completed=500,
                                   errors=0, verified_bytes=50000, p50_us=n, p99_us=n*4,
                                   client=usage, server=usage.copy()))
                start += 70
        self.record = dict(profile, reference="github.com/quic-go/quic-go v0.66.0",
                           jobs=500, verified_bytes=50000, seconds=60, trials=trials)

        capacity = []
        start = 1600
        for row in trials:
            done = 1050 if row["side"] == "L" else 1000
            capacity.append(dict(round=row["round"], side=row["side"], start=start, warm_end=start+10,
                                 end=start+70, drain_end=start+71, requests=done+112, completed=done, warmup=100, drained=12,
                                 errors=0, verified_bytes=done*200))
            start += 80
        self.saturation = dict(profile, reference=release.REFERENCE, warmup_seconds=10, seconds=60,
                               workers=16, bytes_per_job=200, trials=capacity)

    def save(self, directory, name, data):
        report = b"test fixture only"
        metadata = dict(data, sha=self.sha, report_sha256=hashlib.sha256(report).hexdigest())
        (directory / (name+".report")).write_bytes(report)
        (directory / (name+".json")).write_text(json.dumps(metadata))

    def write(self):
        self.save(self.private, "business", self.record)

    def write_pair(self):
        self.save(self.private, "review", dict(reviewer="fixture", scope="test only", independent=True,
                                               unresolved=0, retest="not_required"))
        old = self.canary["previous"]

        def sample(sha, t):
            return dict(sha=sha, start=t, end=t+60, requests=300, completed=300, errors=0,
                        p50_us=50, p99_us=90, cpu_us=1500, peak_rss_bytes=8000000)

        for index, (name, project) in enumerate(release.evidence.APPLICATIONS.items()):
            child = self.private / name
            child.mkdir()
            version = "v0.20.0" if index else "v0.27.0"
            t = 100 + index * 4000
            canary = dict(application=project, version=version, os="linux", client_host="client",
                          server_host="server", previous=old, owner="operator", authorization="fixture",
                          objectives_met=True, cohort="fixture", start=t, end=t+60, eligible=600,
                          candidate=sample(self.sha, t), control=sample(old, t),
                          rollback=dict(start=t+65, end=t+125, restored=sample(old, t+65), candidate_requests=0))
            self.save(child, "canary", canary)
            for label, record in (("business", self.record), ("saturation", self.saturation)):
                data = dict(copy.deepcopy(record), application=project, version=version)
                for row in data["trials"]:
                    for field in ("start", "warm_end", "end", "drain_end"):
                        if field in row:
                            row[field] += t + 100
                self.save(child, label, data)

    def projects(self):
        return release.check_projects(self.private, self.sha, release.evidence.verify(self.private, self.sha))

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
                            sample[key] = sample[key] * 100 // 95
                    with self.assertRaisesRegex(ValueError, "upper bound"):
                        self.check()
                    self.record = saved

    def test_exact_bounds_and_saturated_throughput(self):
        throughput = release.saturation_intervals(self.saturation, self.canary)
        self.assertEqual(throughput["throughput"]["lower95"], 1.05)
        self.assertEqual(release.failed_metrics(throughput), [])
        business = release.application_intervals(self.record, self.canary)
        self.assertEqual(business["p99_us"]["upper95"], 0.95)
        self.assertEqual(release.failed_metrics(business), [])
        self.assertEqual(release.failed_metrics(throughput, target=True), ["throughput"])
        self.assertEqual(release.failed_metrics(business, target=True), ["p50_us", "p99_us"])
        stretch = dict(throughput=dict(lower95=1.10), p50_us=dict(upper95=0.90),
                       p99_us=dict(upper95=0.90), server_rss=dict(upper95=0.999))
        self.assertEqual(release.failed_metrics(stretch, target=True), [])
        for key in ("p50_us", "p99_us", "server_rss", "client_busy"):
            result = {key: dict(upper95=0.951 if key.startswith("p") else 1)}
            self.assertEqual(release.failed_metrics(result), [key])
        # The median passes. The lower confidence bound must still block release.
        for row in self.saturation["trials"]:
            if row["side"] == "L" and row["round"] < 4:
                row.update(completed=1049, requests=1161, verified_bytes=1049*200)
        throughput = release.saturation_intervals(self.saturation, self.canary)
        self.assertEqual(throughput["throughput"]["ratio"], 1.05)
        self.assertEqual(release.failed_metrics(throughput), ["throughput"])

    def test_saturation_accounting_and_time(self):
        rows = self.saturation["trials"]
        for fields in (dict(workers=8), dict(warmup_seconds=9), dict(seconds=61), dict(bytes_per_job=199),
                       dict(trials=rows[:-1]), dict(trials=[rows[1], rows[0]] + rows[2:]),
                       dict(client_host="other"), dict(reference="different")):
            with self.subTest(fields=list(fields)), self.assertRaises(ValueError):
                release.saturation_intervals(dict(self.saturation, **fields), self.canary)
        for fields in (dict(errors=1), dict(requests=1), dict(completed=False), dict(warmup=0),
                       dict(drained=17), dict(drained=True), dict(verified_bytes=1), dict(round=True),
                       dict(warm_end=1611), dict(end=1671), dict(extra=1),
                       dict(drain_end=1669), dict(drain_end=1681), dict(drain_end=2**63)):
            bad = [dict(rows[0], **fields)] + rows[1:]
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                release.saturation_intervals(dict(self.saturation, trials=bad), self.canary)

    def test_both_projects_are_required_independently(self):
        self.write_pair()
        results = self.projects()
        self.assertEqual(set(results), {"goproxy", "go-containerregistry"})
        self.assertTrue(all(len(r) == 9 for r in results.values()))
        registry = self.private / "go-containerregistry"
        path = registry / "saturation.json"
        original = json.loads(path.read_bytes())
        for key, value in (("reference", "wrong"), ("server_host", "wrong"), ("sha", "c"*40),
                           ("report_sha256", "e"*64)):
            path.write_text(json.dumps(dict(original, **{key: value})))
            with self.subTest(key=key), self.assertRaises(ValueError):
                self.projects()
        wrong = copy.deepcopy(original)
        for row in wrong["trials"]:
            if row["side"] == "L":
                row.update(completed=1040, requests=1152, verified_bytes=208000)
        path.write_text(json.dumps(wrong))
        with self.assertRaisesRegex(ValueError, "throughput"):
            self.projects()
        path.unlink()
        with self.assertRaisesRegex(ValueError, "saturation"):
            self.projects()

    def test_cross_project_and_cross_mode_overlaps(self):
        self.write_pair()
        path = self.private / "go-containerregistry/saturation.json"
        original = json.loads(path.read_bytes())
        for shift in (-4000, -1490):
            bad = copy.deepcopy(original)
            for r in bad["trials"]:
                for k in ("start", "warm_end", "end", "drain_end"):
                    r[k] += shift
            path.write_text(json.dumps(bad))
            with self.subTest(shift=shift), self.assertRaisesRegex(ValueError, "overlap"):
                self.projects()
        # Only the drain overlaps the next canary warm-up.
        path.write_text(json.dumps(original))
        path = self.private / "goproxy/saturation.json"
        data = json.loads(path.read_bytes())
        shift = 4090 - data["trials"][-1]["end"]
        for r in data["trials"]:
            for k in ("start", "warm_end", "end", "drain_end"):
                r[k] += shift
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "overlap"):
            self.projects()

    def test_fixed_load_and_saturation_must_use_same_items(self):
        self.write_pair()
        path = self.private / "goproxy/saturation.json"
        data = json.loads(path.read_bytes())
        data["bytes_per_job"] += 1
        for row in data["trials"]:
            row["verified_bytes"] = row["completed"] * data["bytes_per_job"]
        path.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError, "payloads"):
            self.projects()

    def test_requires_corresponding_public_archive(self):
        self.write_pair()
        with patch.object(release.subprocess, "check_output", return_value="b"*40) as baseline, \
                patch.object(release, "source_digest", return_value="d"*64):
            with self.assertRaisesRegex(ValueError, "incomplete matrix"):
                release.verify(self.private, self.private, self.private, self.sha)
            baseline.return_value = "c"*40
            with self.assertRaisesRegex(ValueError, "v0.4.0"):
                release.verify(self.private, self.private, self.private, self.sha)

    def test_public_matrix_and_scale_remain_mandatory(self):
        self.write_pair()
        matrix = self.private / "matrix"
        for i in range(5):
            child = matrix / str(i)
            child.mkdir(parents=True)
            (child / "environment.json").touch()
        with patch.object(release.subprocess, "check_output", return_value="b"*40), \
                patch.object(release, "source_digest", return_value="d"*64), \
                patch.object(release, "validate_matrix") as validate, \
                patch.object(release, "audit", return_value=(set(), set())) as audit, \
                patch.object(release.subprocess, "run") as scale:
            result = release.verify(self.private, matrix, self.private, self.sha)
            self.assertEqual(len(result), 2)
            validate.assert_called_once_with(sorted(matrix.iterdir()), self.sha, "d"*64)
            self.assertEqual(audit.call_count, 5)
            scale.assert_called_once()
            self.assertIn(self.sha, scale.call_args.args[0])
            self.assertTrue(scale.call_args.kwargs["check"])

    def test_no_release_with_missing_review_or_only_flat_evidence(self):
        self.write()
        with self.assertRaisesRegex(ValueError, "review record"):
            release.verify(self.private, self.private, self.private, self.sha)
        self.save(self.private, "review", dict(reviewer="fixture", scope="test only", independent=True,
                                               unresolved=0, retest="not_required"))
        with self.assertRaisesRegex(ValueError, "directory"):
            release.verify(self.private, self.private, self.private, self.sha)
