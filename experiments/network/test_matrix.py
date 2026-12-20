import json
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import matrix
from vm import smoke


class MatrixTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.out = Path(folder.name)
        self.revision = "a"*40
        self.meta = dict(revision=self.revision, host="192.0.2.2", port=4433, name="probe.test",
                         delay_ms=25, loss=.01, seed=9369, smoke=False)
        (self.out / "environment.json").write_text(json.dumps(self.meta))
        machine = dict(OS="linux", BootHash="1"*64, Revision=self.revision, Dirty=False,
                       Go="go1.27.5", Procs=2, Arch="amd64")
        for label, interop, cfg in matrix.cases(25, .01):
            d = self.out / label
            d.mkdir()
            (d / "environment.json").write_text(json.dumps(dict(self.meta, **cfg, interop=interop)))
            rng = random.Random(self.meta["seed"])
            with (d / "trials.jsonl").open("w") as f:
                for i in range(1 if interop else 10):
                    for side in rng.sample("LQ", 2):
                        dest = ("Q" if side == "L" else "L") if interop else side
                        weak = cfg["loss"] > 0
                        row = dict(cfg, seed=self.meta["seed"]+i, side=side, Sender=side, Receiver=dest,
                                   Controller=cfg["cc"] if side == "L" else "quic-go-default",
                                   Client=machine, Server=dict(machine, BootHash="2"*64),
                                   case="interop" if interop else "up", round=i, exit=0,
                                   timing_interrupted=False, Bytes=65536, SHA256="0"*64,
                                   Handshake=1, Elapsed=60_000_000_000, WarmElapsed=10_000_000_000,
                                   Stats=dict(Packets=60, Lost=1, Window=12000, RTT=30_000_000,
                                              Version=1 if cfg["version"] == 1 else 0x6B3343CF),
                                   Relay=dict(Upstream=100 if weak else 0, Forwarded=99 if weak else 0,
                                              Dropped=int(weak), Downstream=10 if weak else 0,
                                              MinDelay=cfg["delay_ms"]*1_000_000))
                        if row["Controller"] == "auto":
                            row["Stats"].update(ActiveController="bbr" if weak else "newreno", Switches=int(weak))
                        else:
                            row["Stats"].update(ActiveController=row["Controller"], Switches=0)
                        print(json.dumps(row), file=f)

    def test_qualification_is_independent_and_keeps_all_results(self):
        required = {f"v{v}-direct-{cc}" for v in (1, 2) for cc in ("newreno", "reno", "cubic", "auto")}
        required |= {f"v{v}-impaired-{cc}" for v in (1, 2) for cc in ("bbr", "bbr2", "auto")}
        for label, interop, _ in matrix.cases(25, .01):
            if interop:
                continue
            path = self.out / label / "trials.jsonl"
            rows = list(map(json.loads, path.read_text().splitlines()))
            for row in rows:
                if row["side"] == "L":
                    row.update(Bytes=131072 if label in required else 32768, mbps=99999)
            path.write_text("".join(json.dumps(r)+"\n" for r in rows))

        def run(command, success):
            result = subprocess.run([sys.executable, "-B", matrix.__file__, command,
                                     str(self.out), "--revision", self.revision],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode == 0, success, result.stderr)
            return json.loads(result.stdout)

        report = run("qualify", True)
        self.assertTrue(report["passes_qualification"])
        self.assertEqual(report["failed_applicable_scenarios"], [])
        self.assertFalse(report["passes_upload_matrix"])
        self.assertEqual(report["verified_uploads"], 488)
        self.assertEqual(report["verified_interop_uploads"], 8)
        self.assertEqual(len(report["scenarios"]), 24)
        for label, score in report["scenarios"].items():
            self.assertEqual(score["applicable"], label in required)
            self.assertEqual(score["beats_quic_go"], label in required)
            self.assertEqual(score["lower95"], 2 if label in required else .5)
        legacy = run("audit", False)
        self.assertNotIn("passes_qualification", legacy)
        self.assertFalse(legacy["passes_upload_matrix"])

        # The median still wins, but the paired lower bound is exactly parity.
        label = "v2-impaired-auto"
        path = self.out / label / "trials.jsonl"
        rows = list(map(json.loads, path.read_text().splitlines()))
        for row in rows:
            if row["side"] == "L" and row["round"] < 4:
                row["Bytes"] = 65536
        path.write_text("".join(json.dumps(r)+"\n" for r in rows))
        (self.out / "summary.json").write_text(json.dumps(report))
        failed = run("qualify", False)
        self.assertFalse(failed["passes_qualification"])
        self.assertEqual(failed["failed_applicable_scenarios"], [label])
        score = failed["scenarios"][label]
        self.assertEqual((score["ratio"], score["lower95"]), (2, 1))
        self.assertTrue(score["lower_bound_at_least_parity"])
        self.assertFalse(score["beats_quic_go"])

    def test_qualification_locks_settings_and_all_trials(self):
        meta = self.out / "environment.json"
        for change in (dict(delay_ms=24), dict(loss=.02), dict(seed=9370), dict(seed=9369.0)):
            meta.write_text(json.dumps(dict(self.meta, **change)))
            with self.subTest(change), self.assertRaisesRegex(ValueError, "qualification requires"):
                matrix.qualify(self.out, self.revision)
        meta.write_text(json.dumps(self.meta))
        for label in ("v1-direct-interop", "v1-direct-newreno", "v1-direct-bbr"):
            path = self.out / label / "trials.jsonl"
            original = path.read_text()
            path.unlink()
            with self.subTest(label), self.assertRaisesRegex(ValueError, "missing"):
                matrix.qualify(self.out, self.revision)
            path.write_text(original)

        # Even a diagnostic-only scenario must have valid trial evidence.
        path = self.out / "v1-direct-bbr" / "trials.jsonl"
        rows = list(map(json.loads, path.read_text().splitlines()))
        for changes in (dict(exit=1), dict(timing_interrupted=True), dict(seed=1),
                        dict(SHA256="invalid"), dict(error="failed"),
                        dict(Stats=dict(rows[0]["Stats"], ActiveController="auto"))):
            trials = [dict(rows[0], **changes)] + rows[1:]
            path.write_text("".join(json.dumps(r)+"\n" for r in trials))
            with self.subTest(changes), self.assertRaises(ValueError):
                matrix.qualify(self.out, self.revision)

    def test_verdict_uses_raw_measurements_and_all_scenarios(self):
        report = matrix.audit(self.out, self.revision)
        self.assertFalse(report["passes_upload_matrix"])  # Equal throughput.
        self.assertTrue(all(r["lower95"] == 1 and not r["beats_quic_go"]
                            for r in report["scenarios"].values()))
        self.assertEqual(report["verified_interop_uploads"], 8)
        self.assertEqual(set(report["scenarios"]), {
            f"v{version}-{path}-{cc}" for version in (1, 2)
            for path in ("direct", "impaired")
            for cc in ("newreno", "reno", "cubic", "bbr", "bbr2", "auto")
        })
        self.assertEqual(report["scenarios"]["v1-direct-auto"]["switched_uploads"], 0)
        label = "v2-impaired-auto"
        self.assertEqual(report["scenarios"][label]["finished_on_bbr"], 10)
        path = self.out / label / "trials.jsonl"
        rows = list(map(json.loads, path.read_text().splitlines()))
        for row in rows:
            if row["side"] == "L":
                row.update(Bytes=32768, mbps=99999)
        path.write_text("".join(json.dumps(r)+"\n" for r in rows))
        (self.out / "summary.json").write_text(json.dumps(report))
        report = matrix.audit(self.out, self.revision)
        self.assertFalse(report["passes_upload_matrix"])
        self.assertEqual(report["scenarios"][label]["lower95"], .5)

    def test_guest_verification_covers_auto_and_interop(self):
        log = self.out / "guest.log"
        lines = []
        for label, side, peer, cfg in smoke.trials():
            rows = (self.out / label / "trials.jsonl").read_text().splitlines()
            trial = next(r for r in rows if json.loads(r)["Sender"] == side)
            lines.extend([f"CASE {label} {side}", trial])
        self.assertEqual(len(lines), 2 * 56)
        lines.append("VERIFIED_END")
        log.write_text("\n".join(lines))
        with mock.patch("sys.stdout"):
            smoke.verify(log, self.revision)
        index = lines.index("CASE v2-impaired-auto L") + 1
        row = json.loads(lines[index])
        row["Stats"]["Switches"] = 0
        lines[index] = json.dumps(row)
        log.write_text("\n".join(lines))
        with self.assertRaisesRegex(ValueError, "auto controller"):
            smoke.verify(log, self.revision)

    def test_wrong_scope(self):
        with self.assertRaises(ValueError):
            matrix.audit(self.out, "f"*40)
        for changes in (dict(smoke=True), dict(host="::ffff:127.0.0.1"), dict(loss=0), dict(delay_ms=0)):
            (self.out / "environment.json").write_text(json.dumps(dict(self.meta, **changes)))
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                matrix.audit(self.out, self.revision)

    def test_live_matrix_stops_on_first_endpoint_change_between_cases(self):
        target = self.out / "live"

        def read(label):
            return (self.out / label / "trials.jsonl").read_text().splitlines()

        first = read("v1-direct-interop")
        changed = json.loads(read("v1-direct-newreno")[0])
        changed["Server"]["BootHash"] = "3"*64
        results = [subprocess.CompletedProcess([], 0, row, "") for row in first + [json.dumps(changed)]]
        argv = ["matrix.py", "run", str(target), "--host", self.meta["host"],
                "--name", self.meta["name"], "--cert", "test.pem"]
        with mock.patch("sys.argv", argv), mock.patch("sys.stdout"), \
                mock.patch.object(matrix.paired, "prepare", lambda _p, a: (a, self.revision)), \
                mock.patch("subprocess.run", side_effect=results) as probe:
            with self.assertRaisesRegex(ValueError, "endpoint or runtime configuration changed"):
                matrix.main()
        self.assertEqual(probe.call_count, 3)
        failure = (target / "v1-direct-newreno" / "trials.jsonl").read_text().splitlines()
        self.assertEqual(len(failure), 1)
        self.assertEqual(json.loads(failure[0])["Server"], changed["Server"])

    def test_missing_case(self):
        (self.out / "v1-direct-interop" / "trials.jsonl").unlink()
        with self.assertRaises(FileNotFoundError):
            matrix.audit(self.out, self.revision)

    def test_reno_needs_its_own_evidence(self):
        path = self.out / "v1-direct-reno" / "trials.jsonl"
        rows = list(map(json.loads, path.read_text().splitlines()))
        for row in rows:
            if row["side"] == "L":
                row["Controller"] = "newreno"
        path.write_text("".join(json.dumps(r)+"\n" for r in rows))
        with self.assertRaisesRegex(ValueError, "controller"):
            matrix.audit(self.out, self.revision)
        path.unlink()
        with self.assertRaises(FileNotFoundError):
            matrix.audit(self.out, self.revision)

    def test_malformed_trials(self):
        path = self.out / "v1-direct-interop" / "trials.jsonl"
        a, b = map(json.loads, path.read_text().splitlines())
        for records in ([a], [a, a], [b, a], [a, dict(b, Receiver=b["side"])],
                        [a, dict(b, Server=a["Client"])], [a, dict(b, exit=1)],
                        [a, dict(b, Client=dict(b["Client"], Procs=4))],
                        [a, dict(b, timing_interrupted=True)], [a, dict(b, seed=0)]):
            path.write_text("".join(json.dumps(r)+"\n" for r in records))
            with self.subTest(records=records), self.assertRaises(ValueError):
                matrix.audit(self.out, self.revision)
