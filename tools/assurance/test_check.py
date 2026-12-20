"""Synthetic records stay in a private temporary directory."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from . import check
else:
    import check

CHECK = Path(__file__).with_name("check.py")
SHA, PREVIOUS = (c * 40 for c in "ab")


def sample(sha, start=10, end=20):
    return dict(sha=sha, start=start, end=end, requests=10, completed=9, errors=1,
                p50_us=50, p99_us=90, cpu_us=1500, peak_rss_bytes=8000000)


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.records = dict(
            review=dict(reviewer="PRIVATE", scope="test", independent=True, unresolved=0, retest="passed"),
            canary=dict(owner="test", authorization="PRIVATE", objectives_met=True, cohort="test",
                        application="github.com/goproxy/goproxy", version="v0.27.0", os="linux",
                        client_host="a", server_host="b", previous=PREVIOUS, start=10, end=20, eligible=20,
                        candidate=sample(SHA), control=sample(PREVIOUS),
                        rollback=dict(start=20, end=30, candidate_requests=0, restored=sample(PREVIOUS, 20, 30))),
        )
        self.proxy = self.root / "goproxy"
        self.registry = self.root / "go-containerregistry"
        self.proxy.mkdir()
        self.registry.mkdir()
        for name in self.records:
            self.write(name, name)
        self.other = dict(self.records["canary"], application="github.com/google/go-containerregistry",
                          version="v0.20.0", start=60, end=70,
                          candidate=sample(SHA, 60, 70), control=sample(PREVIOUS, 60, 70),
                          rollback=dict(start=70, end=80, candidate_requests=0,
                                        restored=sample(PREVIOUS, 70, 80)))
        (self.registry / "canary.report").write_text("canary")
        (self.registry / "canary.json").write_text(json.dumps(self.other))

    def write(self, name, report):
        data = report.encode()
        folder = self.root if name == "review" else self.proxy
        (folder / (name + ".report")).write_bytes(data)
        self.records[name].update(sha=SHA, report_sha256=hashlib.sha256(data).hexdigest())
        (folder / (name + ".json")).write_text(json.dumps(self.records[name]))

    def verify_cli(self, valid=False):
        args = [sys.executable, "-B", CHECK, self.root, "--sha", SHA, "--milestone", "v1.0.0"]
        run = subprocess.run(args, text=True, capture_output=True, timeout=5)
        self.assertEqual(run.returncode, 0 if valid else 1, run)
        self.assertNotIn("PRIVATE", run.stdout + run.stderr)
        self.assertNotIn(str(self.root), run.stdout + run.stderr)
        output = json.loads(run.stdout if valid else run.stderr)
        self.assertIs(output["human_review_required"], True)
        self.assertIn("records_consistent" if valid else "error", output)
        return output

    def test_review_and_canary(self):
        self.assertEqual(check.verify(self.root, SHA), {"goproxy": self.records["canary"],
                                                        "go-containerregistry": self.other})
        self.assertEqual(self.verify_cli(valid=True)["unresolved"], 0)
        self.records["review"].update(retest="not_required")
        self.write("review", "no retest needed")
        self.verify_cli(valid=True)
        for wrong in ["0" * 40, "foo", PREVIOUS]:
            with self.assertRaises(check.Invalid):
                check.verify(self.root, wrong)
        (self.root / "review.json").unlink()
        self.verify_cli()

    def test_projects_share_hosts_control_and_distinct_windows(self):
        path = self.registry / "canary.json"
        for change in [dict(application=self.records["canary"]["application"]), dict(server_host="new"),
                       dict(client_host="new"), dict(sha="c"*40),
                       dict(previous="c"*40, control=sample("c"*40, 60, 70),
                            rollback=dict(start=70, end=80, candidate_requests=0,
                                          restored=sample("c"*40, 70, 80))),
                       dict(start=39, candidate=sample(SHA, 39, 70), control=sample(PREVIOUS, 39, 70))]:
            path.write_text(json.dumps(dict(self.other, **change)))
            with self.subTest(change=change), self.assertRaises(check.Invalid):
                check.verify(self.root, SHA)

    def test_old_flat_record_and_symlink_cannot_replace_project(self):
        for ext in ("json", "report"):
            (self.root / ("canary." + ext)).write_bytes((self.proxy / ("canary." + ext)).read_bytes())
        archive = self.root / "archive"
        self.proxy.rename(archive)
        self.verify_cli()
        self.proxy.symlink_to(archive, target_is_directory=True)
        self.verify_cli()

    def test_second_report_is_bound_to_its_metadata(self):
        (self.registry / "canary.report").write_text("changed")
        self.assertIn("digest", self.verify_cli()["error"])

    def test_no_competing_application_review(self):
        for name in ("review.json", "review.report"):
            extra = self.proxy / name
            extra.write_bytes((self.root / name).read_bytes())
            self.assertIn("shared review", self.verify_cli()["error"])
            extra.unlink()

    def test_unresolved_findings_block_release(self):
        self.records["review"]["unresolved"] = 1
        self.write("review", "PRIVATE")
        self.assertIn("unresolved", self.verify_cli()["error"])

    def test_rejects_old_milestone(self):
        run = subprocess.run([sys.executable, "-B", CHECK, self.root, "--sha", SHA, "--milestone", "v0.5.0"],
                             text=True, capture_output=True, timeout=5)
        self.assertNotEqual(run.returncode, 0)

    def test_inconsistent_records(self):
        cases = [
            ("review", "sha", PREVIOUS), ("review", "independent", 1),
            ("review", "retest", "pending"), ("review", "unresolved", -1),
            ("review", "unresolved", False), ("review", "scope", ""),
            ("canary", "authorization", " "), ("canary", "objectives_met", False),
            ("canary", "cohort", None), ("canary", "eligible", 19),
            ("canary", "version", "latest"), ("canary", "application", "demo"),
            ("canary", "os", "darwin"), ("canary", "client_host", " B "),
            ("canary", "server_host", None), ("canary", "previous", SHA),
            ("canary", "sha", PREVIOUS), ("canary", "candidate.sha", PREVIOUS),
            ("canary", "control.sha", SHA), ("canary", "candidate.requests", 0),
            ("canary", "control.errors", 0), ("canary", "candidate.errors", 10),
            ("canary", "control.completed", True), ("canary", "candidate.p50_us", 91),
            ("canary", "candidate.cpu_us", False), ("canary", "control.peak_rss_bytes", 0),
            ("canary", "candidate.start", 11), ("canary", "control.end", 20.0),
            ("canary", "candidate.p50_us", 0),
            ("canary", "rollback.start", 19), ("canary", "rollback.end", 2**63),
            ("canary", "rollback.candidate_requests", 1), ("canary", "rollback.restored.sha", SHA),
            ("canary", "rollback.restored.requests", 0), ("canary", "rollback.restored.end", 29),
            ("canary", "rollback.restored.cpu_us", 0), ("canary", "rollback.restored.errors", 10),
        ]
        for name, path, value in cases:
            with self.subTest(name=name, path=path):
                folder = self.root if name == "review" else self.proxy
                file = folder / (name + ".json")
                original = file.read_text()
                obj = node = json.loads(original)
                *parents, key = path.split(".")
                for parent in parents:
                    node = node[parent]
                node[key] = value
                file.write_text(json.dumps(obj))
                with self.assertRaises(check.Invalid):
                    check.verify(self.root, SHA)
                file.write_text(original)

    def test_absent_monitoring_or_report(self):
        self.write("canary", "  ")
        self.verify_cli()
        del self.records["canary"]["control"]["peak_rss_bytes"]
        self.write("canary", "PRIVATE")
        self.verify_cli()

    def test_untrusted_input(self):
        review = self.root / "review.json"
        original = review.read_text()
        for content in ['{"PRIVATE":true,' + original[1:], '{"sha":"PRIVATE",' + original[1:],
                        '["PRIVATE"', "x" * 65537, "[" * 2000]:
            review.write_text(content)
            self.verify_cli()
        review.write_text(original)
        report = self.root / "review.report"
        report.write_text("PRIVATE")
        self.verify_cli()
        report.unlink()
        other = self.root / "PRIVATE"
        other.write_text("review")
        report.symlink_to(other)
        self.verify_cli()
        report.unlink()
        os.mkfifo(report)
        self.verify_cli()


if __name__ == "__main__":
    unittest.main()
