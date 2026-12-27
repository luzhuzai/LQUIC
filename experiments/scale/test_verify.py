"""Use synthetic JSONL to exercise the verifier without opening 10,000 sockets."""
import datetime
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import paired
import verify as v


REVISION = "a" * 40
PROFILE = dict(formal=True, connections=10000, workers=16, packet_workers=4, seed=9369,
               revision=REVISION, echo_mode=v.BOUNDED)
BASE = dict(Goroutines=3, FDs=8, Sockets=0, CPU=10, PeakRSS=100000, LiveHeap=1000, Stack=100, HeapObjects=50)


def meta(cfg, index=0):
    start = datetime.datetime(2026, 1, 1) + datetime.timedelta(seconds=90 * index)
    return {"Phase": "preflight", "Settings": cfg, "Baseline": BASE.copy(),
            "Limits": dict(OpenFDs=8, RequiredFDs=10073, SoftFDLimit=65536, EphemeralPorts=28232),
            "OS": "linux", "Arch": "amd64", "Procs": 4, "Go": "go1.27.5",
            "vcs.modified": "false", "vcs.revision": REVISION, "Started": start.isoformat() + ".123456789Z"}


def records(side="L", minutes=0, index=0, sweeps=100, mode=v.BOUNDED):
    cpu, rss = BASE["CPU"], 120000 if side == "L" else 150000

    def sample(phase, verified, elapsed):
        nonlocal cpu
        cpu += verified * (20000 if side == "L" else 25000)
        r = dict(Phase=phase, Cycle=1, EchoMode=mode, Connections=10000, Verified=verified, Elapsed=elapsed,
                 P50=900 if side == "L" else 1000, P99=2000, PerSecond=verified * 1e9 / elapsed,
                 Usage=dict(BASE, FDs=10009, Sockets=10001, CPU=cpu, PeakRSS=rss),
                 Delta=dict(FDs=0, Sockets=0, Goroutines=0, LiveHeap=0))
        if phase != "measure":
            r["Delta"].update(FDs=10001, Sockets=10001)
        if side == "L":
            r["WorkerQueueDrops"] = 0
        return r

    return [meta(v.settings(dict(PROFILE, echo_mode=mode), side, minutes), index),
            sample("setup", 10000, 10**9), sample("warm", 200000, 10 * 10**9),
            *[sample("measure", 10000 * sweeps * j, j * (60 * 10**9 + 1))
              for j in range(1, (minutes or 1) + 1)],
            dict(Phase="closed", Cycle=1, EchoMode=mode, Usage=dict(BASE, CPU=cpu, PeakRSS=rss), Elapsed=v.SECOND,
                 Delta=dict(FDs=0, Sockets=0, Goroutines=0, LiveHeap=0)),
            dict(Phase="complete", Cycles=1)]


def lines(rows):
    return "".join(json.dumps(r) + "\n" for r in rows).encode()


class VerifyTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(PROFILE, preflight=meta(v.settings(PROFILE, "L", preflight=True)))

    def evidence(self, sweeps=110):
        (self.root / "environment.json").write_text(json.dumps(self.env))
        rows = []
        for index, (i, side) in enumerate(v.schedule(9369, True)):
            raw = lines(records(side, index=index, sweeps=sweeps if side == "L" else 100))
            (self.root / f"{i}-{side}.jsonl").write_bytes(raw)
            rows.append(v.row(raw, self.env, i, side))
        (self.root / "trials.jsonl").write_bytes(lines(rows))
        (self.root / "summary.json").write_text(json.dumps(v.summarize(rows, 9369)))

    def check(self):
        return v.check_paired(self.root, REVISION, 16, 4, 9369)

    def test_recompute_and_enforce_bootstrap(self):
        self.evidence()
        summary = self.check()
        self.assertAlmostEqual(summary["req/s"]["lower95"], 1.1)
        self.assertEqual(summary["echo_mode"], v.BOUNDED)
        self.assertEqual(summary["cpu_unit"]["L"], 20e-6)
        self.assertAlmostEqual(summary["cpu_unit"]["upper95"], .8)
        self.assertEqual(summary["rss"]["upper95"], .8)
        self.assertEqual(summary["p99"]["upper95"], 1)
        for sweeps in (100, 99):
            self.evidence(sweeps)
            with self.assertRaisesRegex(ValueError, "throughput lower bound"):
                self.check()

    def test_only_peak_rss_permits_one_percent(self):
        good = {"req/s": dict(lower95=1.1), "cpu_unit": dict(upper95=.9), "rss": dict(upper95=.9)}
        good["p50"] = dict(upper95=.99)
        for high in (1, 1.01, 1.01009599, 1.0104999):
            v.check_target({**good, "rss": dict(upper95=high)})
        with self.assertRaisesRegex(ValueError, "rss"):
            v.check_target({**good, "rss": dict(upper95=1.0105)})
        for metric in ("cpu_unit", "p50"):
            for high in (1, 1.01):
                with self.subTest(metric=metric, high=high), self.assertRaisesRegex(ValueError, metric):
                    v.check_target({**good, metric: dict(ratio=.8, upper95=high)})

    def test_reject_invalid_resource_counters(self):
        for index, field, value in ((3, "CPU", False), (3, "CPU", 0), (3, "PeakRSS", 110000),
                                    (4, "CPU", 100), (4, "PeakRSS", 1)):
            with self.subTest(index=index, field=field):
                data = records()
                data[index]["Usage"][field] = value
                with self.assertRaisesRegex(ValueError, "CPU|RSS"):
                    v.row(lines(data), self.env, 0, "L")
        data = records()
        data[3]["Usage"]["CPU"] = data[2]["Usage"]["CPU"]
        with self.assertRaisesRegex(ValueError, "missing measured CPU"):
            v.row(lines(data), self.env, 0, "L")

    def test_independent_profile_and_receipts(self):
        self.evidence()
        with self.assertRaises(ValueError):
            v.check_paired(self.root, "b" * 40, 16, 4, 9369)
        with self.assertRaises(ValueError):
            v.check_paired(self.root, REVISION, 16, 0, 9369)
        for name, change in (("summary.json", lambda data: b"{}"),
                             ("0-L.jsonl", lambda data: b" " + data),
                             ("trials.jsonl", lambda data: data.split(b"\n", 1)[1]),
                             ("trials.jsonl", lambda data: data.replace(b'"exit": 0', b'"exit": 1', 1))):
            with self.subTest(name=name):
                path = self.root / name
                raw = path.read_bytes()
                path.write_bytes(change(raw))
                with self.assertRaises(ValueError):
                    self.check()
                path.write_bytes(raw)

    def test_incomplete_or_inconsistent_run(self):
        for index, field, value in ((1, "WorkerQueueDrops", 1), (2, "WorkerQueueDrops", None),
                                    (3, "Connections", 9999), (3, "Verified", 1000001),
                                    (3, "PerSecond", 1), (0, "Procs", 8), (0, "vcs.modified", "true"),
                                    (4, "Phase", "failure"), (5, "Cycles", 2)):
            with self.subTest(index=index, field=field):
                data = records()
                data[index][field] = value
                with self.assertRaises(ValueError):
                    v.row(lines(data), self.env, 0, "L")

    def test_growth_and_reclamation(self):
        for index, key, excess in ((3, "LiveHeap", (128 << 20) + 1), (4, "LiveHeap", (32 << 20) + 1),
                                   (4, "Sockets", 1), (4, "FDs", 3), (4, "Goroutines", 3)):
            with self.subTest(index=index, key=key):
                data = records()
                data[index]["Usage"][key] += excess
                with self.assertRaisesRegex(ValueError, "resource delta"):
                    v.row(lines(data), self.env, 0, "L")
                data[index]["Delta"][key] += excess
                with self.assertRaisesRegex(ValueError, "recovery|growth"):
                    v.row(lines(data), self.env, 0, "L")

    def test_cleanup_deadline_applies_to_success(self):
        data = records()
        data[-2]["Elapsed"] = 15 * v.SECOND
        self.assertEqual(v.row(lines(data), self.env, 0, "L")["exit"], 0)
        for elapsed in (15 * v.SECOND + 1, 0, -1, True, 1.5, None):
            data[-2]["Elapsed"] = elapsed
            with self.assertRaisesRegex(ValueError, "recovery sample"):
                v.row(lines(data), self.env, 0, "L")

    def test_modes_cannot_be_mixed(self):
        legacy = "per-connection-v1"
        for side in "LQ":
            with self.assertRaisesRegex(ValueError, "workload"):
                v.row(lines(records(side, mode=legacy)), self.env, 0, side)
            for i in range(1, 5):
                for marker in (None, legacy):
                    data = records(side)
                    data[i]["EchoMode"] = marker
                    with self.assertRaisesRegex(ValueError, "echo mode"):
                        v.row(lines(data), self.env, 0, side)
        self.evidence()
        for mode in (legacy, None):
            (self.root / "environment.json").write_text(json.dumps(dict(self.env, echo_mode=mode)))
            with self.assertRaisesRegex(ValueError, "bounded echo"):
                self.check()
        path = self.root / "results.jsonl"
        path.write_bytes(lines(records(minutes=20, mode=legacy)))
        with self.assertRaisesRegex(ValueError, "workload"):
            v.check_endurance(path, REVISION, 20)

    def test_endurance_needs_continuous_progress(self):
        path = self.root / "results.jsonl"
        data = records(minutes=20)
        path.write_bytes(lines(data))
        self.assertEqual(v.check_endurance(path, REVISION, 20)["samples"], 20)
        with self.assertRaises(ValueError):
            v.check_endurance(path, REVISION, 60)
        for bad in (data[:4] + data[6:], data[:4] + data[3:], data[:-1], data + data):
            path.write_bytes(lines(bad))
            with self.assertRaises(ValueError):
                v.check_endurance(path, REVISION, 20)

    @patch("paired.subprocess.run")
    def test_keep_nonzero_exit_and_raw_failure(self, run):
        def fail(cmd, stdout, **kwargs):
            self.assertNotIn("-packet-workers", cmd)
            stdout.write('{"Phase":"failure"}\n')
            return paired.subprocess.CompletedProcess(cmd, 1)

        log = io.StringIO()
        run.side_effect = fail
        with self.assertRaises(SystemExit):
            paired.run_trial(["scale"], dict(self.env, output=self.root), 0, "Q", log)
        receipt = json.loads(log.getvalue())
        self.assertEqual(receipt["exit"], 1)
        self.assertEqual(json.loads((self.root / "0-Q.jsonl").read_bytes())["Phase"], "failure")
        self.assertFalse((self.root / "summary.json").exists())

    def retained(self, data, amount=(32 << 20) + 1):
        closed = data[-2]
        closed["Elapsed"] = 15 * v.SECOND
        closed["Delta"]["LiveHeap"] = amount
        closed["Usage"]["LiveHeap"] += amount
        msg = f"resource recovery outside limits: {{LiveHeap:{amount} Goroutines:0 FDs:0 Sockets:0}}"
        data[-1] = dict(Phase="failure", Cycle=1, Error=msg)
        return (msg + "\n").encode()

    def test_diagnostic_preserves_quic_go_udp_warning(self):
        env = dict(self.env, diagnose_retained=True)
        warning = (b"2026/12/17 17:47:41 failed to sufficiently increase receive buffer size "
                   b"(was: 1024 kiB, wanted: 7168 kiB, got: 2048 kiB). See "
                   b"https://github.com/quic-go/quic-go/wiki/UDP-Buffer-Sizes for details.\n")
        data = records("Q")
        error = self.retained(data)
        raw = lines(data)
        result = v.row(raw, env, 0, "Q", 1, warning + error)
        self.assertEqual(result["udp_warning"], warning.decode().strip())
        self.assertEqual(result["exit"], 1)
        for stderr in [warning, warning * 2 + error, b"unknown\n" + error, error + warning]:
            with self.assertRaises(ValueError):
                v.row(raw, env, 0, "Q", 1, stderr)
        with self.assertRaises(ValueError):
            v.row(lines(records()), env, 0, "L", 0, warning)

    def test_diagnostic_exception_is_narrow(self):
        env = dict(self.env, diagnose_retained=True)
        data = records()
        stderr = self.retained(data)
        raw = lines(data)
        self.assertEqual(v.row(raw, env, 0, "L", 1, stderr)["exit"], 1)
        for profile, code, err in ((self.env, 1, stderr), (env, 0, stderr), (env, 2, stderr),
                                   (env, 1, b""), (env, 1, stderr + b"extra error")):
            with self.assertRaises(ValueError):
                v.row(raw, profile, 0, "L", code, err)
        for index, key, value in ((-2, "Elapsed", 1), (-1, "Error", "joined\n" + data[-1]["Error"]),
                                  (2, "WorkerQueueDrops", 1), (3, "Verified", 1000001)):
            invalid = records()
            err = self.retained(invalid)
            invalid[index][key] = value
            with self.assertRaises(ValueError):
                v.row(lines(invalid), env, 0, "L", 1, err)
        for key, amount in (("FDs", 3), ("Goroutines", 3), ("Sockets", 1)):
            invalid = records()
            err = self.retained(invalid)
            invalid[-2]["Delta"][key] += amount
            invalid[-2]["Usage"][key] += amount
            with self.assertRaisesRegex(ValueError, "recovery outside limits"):
                v.row(lines(invalid), env, 0, "L", 1, err)
        data = records()
        err = self.retained(data, 32 << 20)
        with self.assertRaises(ValueError):
            v.row(lines(data), env, 0, "L", 1, err)

    def run_diagnostic(self, fail_side="Q", extra=False, mode=v.BOUNDED):
        out = self.root / "diagnostic"
        args = ["paired.py", str(out), "--binary", "scale", "--formal", "--diagnose-retained",
                "--connections", "10000", "--workers", "16", "--packet-workers", "4", "--echo-mode", mode]
        order = list(v.schedule(9369, True))
        runs = []

        def trial(cmd, stdout, stderr, **kwargs):
            index = len(runs)
            i, side = order[index]
            self.assertEqual(cmd[cmd.index("-impl")+1], "lquic" if side == "L" else "quic-go")
            self.assertEqual(cmd[cmd.index("-echo-mode")+1], mode)
            data = records(side, index=index, sweeps=100+i if side == "L" else 100, mode=mode)
            if side == fail_side:
                stderr.write(self.retained(data).decode())
            if extra:
                data[2]["Connections"] = 9999
            runs.append(lines(data))
            stdout.write(runs[-1].decode())
            return paired.subprocess.CompletedProcess(cmd, int(side == fail_side))

        preflight = [REVISION, json.dumps(meta(v.settings(dict(PROFILE, echo_mode=mode), "L", preflight=True)))]
        with patch("sys.argv", args), patch("sys.stdout", io.StringIO()), \
                patch("paired.subprocess.check_output", side_effect=preflight), \
                patch("paired.subprocess.run", side_effect=trial), self.assertRaises(SystemExit) as stopped:
            paired.main()
        self.assertNotEqual(stopped.exception.code, 0)
        self.assertFalse((out / "summary.json").exists())
        self.assertEqual(len(runs), 1 if extra else 20)
        for (i, side), raw in zip(order, runs):
            self.assertEqual((out / f"{i}-{side}.jsonl").read_bytes(), raw)
        with self.assertRaisesRegex(ValueError, "wrong evidence mode"):
            v.check_paired(out, REVISION, 16, 4, 9369)
        return out

    def test_diagnostics_keep_all_process_exits(self):
        out = self.run_diagnostic()
        receipts = [json.loads(line) for line in (out / "trials.jsonl").read_bytes().splitlines()]
        self.assertEqual([r["exit"] for r in receipts], [int(s == "Q") for _, s in v.schedule(9369, True)])
        report = v.check_paired(out, REVISION, 16, 4, 9369, diagnostic=True)
        self.assertFalse(report["release_eligible"])
        self.assertEqual(report["recovery"]["Q"]["failed"], 10)
        self.assertEqual(report["recovery"]["L"]["failed"], 0)
        (out / "0-Q.stderr").write_bytes(b"")
        with self.assertRaisesRegex(ValueError, "stderr"):
            v.check_paired(out, REVISION, 16, 4, 9369, diagnostic=True)

    def test_clean_diagnostic_is_still_not_formal(self):
        out = self.run_diagnostic(fail_side=None)
        report = v.check_paired(out, REVISION, 16, 4, 9369, diagnostic=True)
        rows = [json.loads(line) for line in (out / "trials.jsonl").read_bytes().splitlines()]
        expected = v.summarize(rows, 9369)["req/s"]
        self.assertEqual(report["throughput_ratio"], dict(median=expected["ratio"],
                         lower95=expected["lower95"], upper95=expected["upper95"]))

    def test_additional_failure_stops_diagnostic(self):
        out = self.run_diagnostic(fail_side="L", extra=True)
        self.assertFalse((out / "diagnostics.json").exists())

    def test_legacy_reproduction_is_diagnostic_only(self):
        mode = "per-connection-v1"
        out = self.run_diagnostic(mode=mode)
        report = v.check_paired(out, REVISION, 16, 4, 9369, diagnostic=True)
        self.assertEqual(report["echo_mode"], mode)
        self.assertFalse(report["release_eligible"])
        rows = [json.loads(line) for line in (out / "trials.jsonl").read_bytes().splitlines()]
        with self.assertRaisesRegex(ValueError, "bounded echo"):
            v.summarize(rows, 9369)
        rows[3]["echo_mode"] = v.BOUNDED
        with self.assertRaisesRegex(ValueError, "echo mode"):
            v.diagnostics(rows, 9369)
        args = ["paired.py", str(out), "--binary", "scale", "--formal", "--echo-mode", mode]
        with patch("sys.argv", args), patch("sys.stderr", io.StringIO()), self.assertRaises(SystemExit):
            paired.main()


if __name__ == "__main__":
    unittest.main()
