import json
from pathlib import Path
import random
import subprocess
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
                        print(json.dumps(row), file=f)

    def test_verdict_uses_raw_measurements_and_all_scenarios(self):
        report = matrix.audit(self.out, self.revision)
        self.assertTrue(report["passes_upload_matrix"])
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
