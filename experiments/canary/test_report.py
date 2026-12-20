"""Synthetic, temporary inputs for report.py. No live hosts or release credentials."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import report
else:
    import report


class ReportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.args = argparse.Namespace(mode="canary", sha="b"*40, owner="test", authorization="fixture",
                                      cache=root/"cache", input=root/"input", private=root/"private",
                                      binary=root/"current", stable_binary=root/"stable")
        self.args.binary.write_bytes(b"current")
        self.args.stable_binary.write_bytes(b"old")
        for module in report.MODULES:
            for extension in (".info", ".mod", ".zip"):
                path = self.args.cache / (module[1:] + extension)
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(b"x")
        self.build("canary", "L", 100)

    def build(self, label, side, start):
        canary = label == "canary"
        folder = self.args.input / label
        folder.mkdir(parents=True)
        jobs = [",".join(report.HEADER)]
        phases = []
        receipts = {"control": {}, "candidate": {}}
        latency = 500 if side == "L" else 1000
        for i, (seconds, percent) in enumerate(report.CANARY if canary else report.PAIRED):
            counts = {"candidate": 0, "control": 0}
            for j in range(seconds*10):
                selected = (j % 10 == 4 and percent == 10) or (percent == 50 and j % 2 == 0)
                target = "candidate" if selected else "control"
                module = report.MODULES[counts[target] % 2]
                counts[target] += 1
                bins = receipts[target]
                t = str(start + j//10)
                bins[t] = bins.get(t, 0) + 3
                jobs.append(f"{i},{start},{j},{target},{module},{j*100000000+50000000},{latency},ok")
            counts["total"] = sum(counts.values())
            phase = dict(start=start, end=start+seconds, stack=side, percent=percent, protocol="h3")
            for name, count in counts.items():
                phase[name] = dict(requests=count, completed=count, errors=0, late=0, verified_bytes=3*count,
                                   p50_us=latency if count else 0, p99_us=latency if count else 0)
            phases.append(phase)
            start += seconds
        for role in ("client", "candidate", "control") if canary else ("client", "candidate"):
            record = dict(role=role, exit=0, host=("1" if role == "client" else "2")*64,
                          binary=report.digest(b"old" if role == "control" else b"current"))
            windows = phases[1:2] if role == "candidate" else phases[1::2]
            record["samples"] = [self.sample(p["start"], latency) for p in windows]
            if role == "client":
                record.update(samples_csv="\n".join(jobs)+"\n", output=phases)
            else:
                bins = receipts[role if canary else "control"]
                port = 4434 if canary and role == "candidate" else 4433
                record["output"] = [dict(ready=True, stack=side, addr=f"10.0.0.2:{port}"),
                                    dict(stack=side, protocol="h3", requests=sum(bins.values()), seconds=bins)]
            (folder / (role+".json")).write_text(json.dumps(record))

    @staticmethod
    def sample(start, load):
        rows = [[j*100_000_000, start+load*j//600, load*4096 if j == 320 else 4096,
                 start*100+load*j//600, start*200+j*20] for j in range(601)]
        counters = dict(cpu_us=load*10000, peak_rss_bytes=load*4096, busy_ticks=load, total_ticks=12000)
        return dict(start=start, end=start+60, ticks_per_sec=100, timeline=rows, host=counters)

    def generate(self):
        with patch.object(report.subprocess, "check_output", return_value="a"*40):
            report.generate(self.args)

    def paired(self):
        self.generate()
        self.args.mode = "paired"
        order = random.Random(9369)
        t = 300
        for i in range(10):
            for side in order.sample("LQ", 2):
                self.build(f"{i}-{side}", side, t)
                t += 80

    def test_accounting(self):
        self.paired()
        self.generate()
        for name in ("canary", "business"):
            raw = (self.args.private / (name+".report")).read_bytes()
            record = json.loads((self.args.private / (name+".json")).read_bytes())
            self.assertEqual(record.pop("report_sha256"), report.digest(raw))
            self.assertEqual(record, json.loads(raw)["record"])
        self.assertEqual(len(record["trials"]), 20)
        self.assertEqual(record["trials"][0]["completed"], 600)
        with self.assertRaisesRegex(ValueError, "existing evidence"):
            self.generate()

    def test_wrong_csv_and_summary(self):
        path = self.args.input / "canary/client.json"
        original = json.loads(path.read_bytes())
        sample = original["samples_csv"]
        for bad in (sample.replace(",ok", ",error", 1), sample.split("\n", 2)[-1],
                    sample + sample, sample.replace(",500,ok", ",100000,ok"),
                    sample.replace(",500,ok", ",1000000,ok", 1),
                    sample.replace(",control,", ",candidate,", 1)):
            with self.subTest(change=bad[:100]), self.assertRaises(ValueError):
                report.check_jobs(dict(original, samples_csv=bad), "L", report.CANARY,
                                  dict.fromkeys(report.MODULES, 3))
        original["output"][1]["control"]["verified_bytes"] -= 1
        path.write_text(json.dumps(original))
        self.assert_failure("canary", "verified bytes")

    def assert_failure(self, name, reason):
        with self.assertRaisesRegex(ValueError, reason):
            self.generate()
        self.assertTrue((self.args.private / (name+".failed.report")).exists())
        self.assertFalse((self.args.private / (name+".json")).exists())
        self.assertFalse((self.args.private / (name+".report")).exists())

    def test_rollback_leak(self):
        path = self.args.input / "canary/candidate.json"
        data = json.loads(path.read_bytes())
        bins = data["output"][1]["seconds"]
        bins["190"] = bins.pop(next(iter(bins)))
        path.write_text(json.dumps(data))
        self.assert_failure("canary", "rollback")

    def test_binary_mismatch(self):
        self.args.binary.write_bytes(b"replacement")
        self.assert_failure("canary", "binary digest")

    def test_require_complete_series_on_every_side(self):
        path = self.args.input / "canary/control.json"
        data = json.loads(path.read_bytes())
        del data["samples"][1]["timeline"]
        path.write_text(json.dumps(data))
        self.assert_failure("canary", "timeline")

    def test_timeline_integrity_and_clock_boundaries(self):
        raw = self.sample(100, 500)
        raw["timeline"][2][0] += 49_999_999
        report.verify_timeline(raw)
        for change in (lambda s: s["timeline"].pop(),
                       lambda s: s["timeline"].append(s["timeline"][-1]),
                       lambda s: s.pop("ticks_per_sec"),
                       lambda s: s.update(ticks_per_sec=False),
                       lambda s: s.update(ticks_per_sec=0),
                       lambda s: s.update(ticks_per_sec=250)):
            sample = deepcopy(raw)
            change(sample)
            with self.assertRaises(ValueError):
                report.verify_timeline(sample)
        for i, value in ((0, 199_999_999), (0, 250_000_000), (1, 0), (1, True),
                         (2, 0), (2, 1.5), (2, 10**9), (3, 0), (3, 10030),
                         (4, 20020), (4, -1)):
            sample = deepcopy(raw)
            sample["timeline"][2][i] = value
            with self.subTest(i=i, value=value), self.assertRaises(ValueError):
                report.verify_timeline(sample)
        for key in raw["host"]:
            sample = deepcopy(raw)
            sample["host"][key] += 1
            with self.assertRaisesRegex(ValueError, key):
                report.verify_timeline(sample)

    def test_no_passing_credentials_on_performance_tie(self):
        self.paired()
        for path in self.args.input.glob("*-L/candidate.json"):
            data = json.loads(path.read_bytes())
            observed = data["samples"][0]
            observed["host"]["busy_ticks"] = 1000
            for j, row in enumerate(observed["timeline"]):
                row[3] = observed["start"]*100 + 1000*j//600
            path.write_text(json.dumps(data))
        self.assert_failure("business", "server_busy")
        failed = json.loads((self.args.private / "business.failed.report").read_bytes())
        self.assertEqual(failed["intervals"]["server_busy"]["upper95"], 1)


if __name__ == "__main__":
    unittest.main()
