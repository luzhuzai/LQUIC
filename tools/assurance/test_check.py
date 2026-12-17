"""Synthetic records stay in a private temporary directory."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

CHECK = Path(__file__).with_name("check.py")
SHA, PREVIOUS, PARENT = (c * 40 for c in "abc")


def sample(sha):
    return dict(sha=sha, requests=10, completed=9, errors=1, p50_us=50, p99_us=90)


def drill():
    rollback = dict(start=20, end=30, candidate_requests=0, restored=sample(PREVIOUS))
    return dict(start=10, end=20, previous=PREVIOUS, candidate=sample(SHA), rollback=rollback)


def comparison(base):
    return (f"Comparing {base} with {SHA}\n"
            "Public Go API: 11 baseline packages, 12 candidate packages, 0 incompatible changes\n")


class EvidenceTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        auth = dict(owner="test", authorization="test", objectives_met=True)
        self.records = dict(
            review=dict(reviewer="test", scope="test", independent=True, unresolved=0, retest="passed"),
            canary=dict(**auth, **drill(), cohort="test", eligible=20, control=sample(PREVIOUS)),
            production=dict(**auth, start=1, end=30, candidate=sample(SHA), drill=drill()),
            maintenance=dict(maintainer="test", security_owner="test", support_policy="test"),
            api=dict(reviewer="test"),
        )
        for name in self.records:
            self.write(name, comparison(PARENT) + comparison(PREVIOUS) if name == "api" else name)

    def write(self, name, report):
        data = report.encode()
        (self.root / (name + ".report")).write_bytes(data)
        self.records[name].update(sha=SHA, report_sha256=hashlib.sha256(data).hexdigest())
        (self.root / (name + ".json")).write_text(json.dumps(self.records[name]))

    def verify(self, valid=False, stable=True, parent=PARENT):
        args = [sys.executable, "-B", CHECK, self.root, "--sha", SHA, "--milestone"]
        args += ["v1.0.0", "--api-baseline", PREVIOUS, "--parent", parent] if stable else ["v0.5.0"]
        run = subprocess.run(args, text=True, capture_output=True, timeout=5)
        self.assertEqual(run.returncode, 0 if valid else 1, run)
        self.assertNotIn("PRIVATE", run.stdout + run.stderr)
        self.assertNotIn(str(self.root), run.stdout + run.stderr)
        output = json.loads(run.stdout if valid else run.stderr)
        self.assertIs(output["human_review_required"], True)
        self.assertIn("records_consistent" if valid else "error", output)
        return output

    def test_milestones(self):
        self.verify(valid=True)
        (self.root / "maintenance.json").unlink()
        self.verify()
        self.records["review"]["unresolved"] = 2
        self.write("review", "test")
        self.assertEqual(self.verify(valid=True, stable=False)["unresolved"], 2)

    def test_inconsistent_records(self):
        cases = [
            ("review", "sha", PREVIOUS), ("review", "independent", 1),
            ("review", "retest", "pending"), ("review", "unresolved", -1),
            ("canary", "authorization", " "), ("canary", "objectives_met", False),
            ("canary", "cohort", None), ("canary", "eligible", 19),
            ("canary", "control.sha", SHA), ("canary", "candidate.requests", 0),
            ("canary", "control.errors", 11), ("canary", "candidate.p50_us", 91),
            ("canary", "rollback.start", 19), ("canary", "rollback.restored.sha", SHA),
            ("canary", "rollback.candidate_requests", 1), ("production", "end", 1),
            ("production", "candidate.completed", True), ("production", "drill.previous", SHA),
            ("production", "drill.rollback.restored.requests", 0),
            ("maintenance", "security_owner", ""), ("api", "reviewer", ""),
        ]
        for name, path, value in cases:
            with self.subTest(name=name, path=path):
                file = self.root / (name + ".json")
                original = file.read_text()
                obj = node = json.loads(original)
                *parents, key = path.split(".")
                for parent in parents:
                    node = node[parent]
                node[key] = value
                file.write_text(json.dumps(obj))
                self.verify()
                file.write_text(original)

    def test_api_output(self):
        for bad in [comparison(PARENT), comparison(PREVIOUS).replace(SHA, PARENT),
                    comparison(PREVIOUS).replace("12 candidate", "10 candidate"),
                    comparison(PREVIOUS).replace("0 incompatible", "1 incompatible"), "PRIVATE"]:
            self.write("api", comparison(PARENT) + bad)
            self.verify()
        self.write("api", comparison(PREVIOUS))
        self.verify()
        self.verify(valid=True, parent=PREVIOUS)

    def test_untrusted_input(self):
        review = self.root / "review.json"
        original = review.read_text()
        for content in ['{"PRIVATE":true,' + original[1:], '{"sha":"PRIVATE",' + original[1:],
                        '["PRIVATE"', "x" * 65537, "[" * 2000]:
            review.write_text(content)
            self.verify()
        review.write_text(original)
        report = self.root / "review.report"
        report.write_text("PRIVATE")
        self.verify()
        report.unlink()
        other = self.root / "PRIVATE"
        other.write_text("review")
        report.symlink_to(other)
        self.verify()
        report.unlink()
        os.mkfifo(report)
        self.verify()


if __name__ == "__main__":
    unittest.main()
