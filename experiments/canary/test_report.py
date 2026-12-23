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
    from . import drive, report
else:
    import drive
    import report


class ReportTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.args = argparse.Namespace(mode="canary", application=report.PROXY, sha="b"*40, owner="test", authorization="fixture",
                                      cache=root/"cache", input=root/"input", private=root/"private",
                                      binary=root/"current", stable_binary=root/"stable")
        self.args.binary.write_bytes(b"current")
        self.args.stable_binary.write_bytes(b"old")
        for module in report.MODULES:
            for extension in (".info", ".mod", ".zip"):
                path = self.args.cache / (module[1:] + extension)
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(b"x")
        self.sizes = dict.fromkeys(report.MODULES, 3)
        self.build("canary", "L", 100)

    def use_registry(self, sizes=(5, 7)):
        self.args.application = report.REGISTRY
        self.args.input /= "registry"
        self.args.private /= "go-containerregistry"
        self.sizes = dict(zip(report.MODULES, sizes))
        self.build("canary", "L", 100)

    def write_role(self, folder, record):
        for item in [record, *record["output"]]:
            item["application"] = self.args.application
        (folder / (record["role"] + ".json")).write_text(json.dumps(record))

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
            sizes = dict.fromkeys(counts, 0)
            for j in range(seconds*10):
                selected = (j % 10 == 4 and percent == 10) or (percent == 50 and j % 2 == 0)
                target = "candidate" if selected else "control"
                module = report.MODULES[counts[target] % 2]
                counts[target] += 1
                sizes[target] += self.sizes[module]
                bins = receipts[target]
                t = str(start + j//10)
                bins[t] = bins.get(t, 0) + report.GETS[self.args.application]
                jobs.append(f"{i},{start},{j},{target},{module},{j*100000000+50000000},{latency},ok")
            counts["total"] = sum(counts.values())
            sizes["total"] = sum(sizes.values())
            phase = dict(start=start, end=start+seconds, stack=side, percent=percent, protocol="h3")
            for name, count in counts.items():
                phase[name] = dict(requests=count, completed=count, errors=0, late=0, verified_bytes=sizes[name],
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
            self.write_role(folder, record)

    @staticmethod
    def sample(start, load):
        rows = [[j*100_000_000, start+load*j//600, load*4096 if j == 320 else 4096,
                 start*100+load*j//600, start*200+j*20] for j in range(601)]
        counters = dict(cpu_us=load*10000, peak_rss_bytes=load*4096, busy_ticks=load, total_ticks=12000)
        return dict(start=start, end=start+60, ticks_per_sec=100, timeline=rows, host=counters)

    def generate(self):
        def run(args, **_):
            if args[0] == "git":
                return "a"*40
            self.assertEqual(args[:-1], ["go", "run", "-mod=readonly", ".", "manifest",
                                        "--application", "go-containerregistry", "--cache"])
            cache = Path(args[-1])
            self.assertTrue(cache.is_absolute())
            self.assertEqual(len(list(cache.rglob("*.zip"))), 2)
            return json.dumps(self.sizes).encode()

        with patch.object(report.subprocess, "check_output", side_effect=run):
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

    def build_capacity(self, label, side, start, completed):
        folder = self.args.input / label
        folder.mkdir(parents=True)
        size = sum(self.sizes.values())
        jobs = [",".join(report.CAPACITY_HEADER)]
        for worker in range(16):
            # An attempt straddling warm_end stays in the warm-up. One ending
            # exactly at the measurement cutoff is part of the drain.
            at = 10 * report.NS + worker
            jobs.append(f"{len(jobs)-1},{worker},0,{at},{size},ok")
            for j in range(completed):
                finish = at + report.NS
                jobs.append(f"{len(jobs)-1},{worker},{at},{finish},{size},ok")
                at = finish
            jobs.append(f"{len(jobs)-1},{worker},{at},{70*report.NS+worker},{size},ok")
        requests = len(jobs) - 1
        for role in ("client", "candidate"):
            data = dict(role=role, exit=0, host=("1" if role == "client" else "2")*64,
                        binary=report.digest(b"current"), samples=[self.sample(start+10, 500)])
            if role == "client":
                phase = dict(start=start, warm_end=start+10, end=start+70, stack=side, protocol="h3",
                             workers=16, requests=requests, completed=16*completed, errors=0, warmup=16,
                             drained=16, verified_bytes=16*completed*size)
                data.update(samples_csv="\n".join(jobs)+"\n", output=[phase])
            else:
                gets = requests * 2 * report.GETS[self.args.application]
                bins = {str(start-1): 1, str(start+20): gets-2, str(start+76): 1}
                data["output"] = [dict(ready=True, stack=side, addr="10.0.0.2:4433"),
                                  dict(stack=side, protocol="h3", requests=gets, seconds=bins)]
            self.write_role(folder, data)

    def saturation(self, left=21):
        self.args.input /= "saturated"
        self.args.mode = "saturation"
        order = random.Random(9369)
        start = 3000
        for i in range(10):
            for side in order.sample("LQ", 2):
                self.build_capacity(f"{i}-{side}", side, start, left if side == "L" else 20)
                start += 80

    def test_registry_complete_and_saturation_boundary(self):
        self.use_registry()
        self.paired()
        self.generate()
        self.saturation()
        self.generate()
        business = json.loads((self.args.private/"business.json").read_bytes())
        self.assertEqual(business["application"], "github.com/google/go-containerregistry")
        self.assertEqual(business["version"], "v0.22.1")
        self.assertEqual(business["verified_bytes"], 600*6)
        record = json.loads((self.args.private/"saturation.json").read_bytes())
        raw = (self.args.private/"saturation.report").read_bytes()
        self.assertEqual(record.pop("report_sha256"), report.digest(raw))
        body = json.loads(raw)
        self.assertEqual(record, body["record"])
        self.assertEqual(body["settings"]["gets_per_job"], 8)
        self.assertEqual(record["bytes_per_job"], 12)
        self.assertEqual(body["intervals"]["throughput"]["lower95"], 1.05)
        self.assertFalse(body["target_10pct_met"])
        self.assertEqual(body["failed_metrics"], [])
        self.assertEqual(len(record["trials"]), 20)
        for trial in record["trials"]:
            self.assertEqual(trial["drain_end"], trial["end"] + 1)
            self.assertEqual(trial["requests"] - trial["completed"], 32)
            self.assertEqual(trial["verified_bytes"], trial["completed"]*12)
        client = body["runs"]["0-Q"]["client"]
        self.assertNotIn("samples_csv", client["data"])
        source = json.loads((self.args.input/"0-Q/client.json").read_bytes())
        self.assertEqual(client["samples_sha256"], report.digest(source["samples_csv"].encode()))

    def test_proxy_saturation_independent_of_paired(self):
        self.generate()
        self.saturation(left=20)
        self.assert_failure("saturation", "throughput")
        diagnostic = json.loads((self.args.private/"saturation.failed.report").read_bytes())
        self.assertEqual(diagnostic["intervals"]["throughput"]["lower95"], 1)
        self.assertEqual(diagnostic["failed_metrics"], ["throughput"])
        self.assertEqual(len(diagnostic["record"]["trials"]), 20)
        self.assertEqual(diagnostic["settings"]["gets_per_job"], 6)

    def test_link_profile_is_written_before_first_trial_and_reconciled(self):
        # 320 cycles of 35,625,000 bytes in 60 s yields exactly 1.52 Gbit/s.
        self.use_registry((1_000_000, 34_625_000))
        self.generate()
        self.args.input /= "saturated"
        self.args.mode = "saturation"
        declaration = self.args.input / "capacity-profile.json"
        argv = ["drive.py", "saturation", str(self.args.input), "--application", report.REGISTRY,
                "--config", "test", "--client", "A", "--server", "B", "--addr", "10.0.0.2",
                "--directory", "fixture", "--rate", "10", "--capacity-profile", "link-1610"]

        def trial(args, folder, side, phases, watches):
            self.assertTrue(declaration.is_file())
            self.build_capacity(folder.name, side, 3000 + 80*(start.call_count-1), 20)

        with patch("sys.argv", argv), patch.object(drive.time, "time", return_value=2900), \
                patch.object(drive, "run", side_effect=trial) as start:
            drive.main()
        self.assertEqual(start.call_count, 20)
        self.generate()
        data = json.loads((self.args.private / "saturation.report").read_bytes())
        self.assertEqual(data["record"]["capacity_profile"], "link-1610")
        self.assertEqual(data["record"]["profile_declared_at"], 2900)
        self.assertEqual(data["intervals"]["throughput"]["lquic_bps"]["lower95"], 1_520_000_000)
        self.assertEqual(data["failed_metrics"], [])
        self.assertFalse(data["target_10pct_met"])

    def test_link_profile_cannot_qualify_a_slow_pair(self):
        self.generate()
        self.saturation()
        (self.args.input / "capacity-profile.json").write_text(
            json.dumps(dict(capacity_profile="link-1610", profile_declared_at=2900)))
        self.assert_failure("saturation", "throughput")

    def test_capacity_csv_and_accounting(self):
        self.build_capacity("single", "L", 100, 2)
        data = json.loads((self.args.input/"single/client.json").read_bytes())
        self.assertEqual(report.check_capacity(data, "L", 6), 171)
        rows = data["samples_csv"].splitlines()
        for i, column, value in ((0, 0, "wrong"), (1, 0, "1"), (1, 1, "1"), (1, 2, "-1"),
                                 (2, 2, "9999999999"), (3, 3, "1"), (3, 4, "7"), (4, 5, "error"),
                                 (4, 2, "70000000000"), (5, 1, "16")):
            bad = list(rows)
            fields = bad[i].split(",")
            fields[column] = value
            bad[i] = ",".join(fields)
            with self.subTest(row=i, column=column), self.assertRaises(ValueError):
                report.check_capacity(dict(data, samples_csv="\n".join(bad)), "L", 6)
        for key in ("workers", "completed", "warmup", "drained", "requests", "verified_bytes",
                    "errors", "warm_end", "end"):
            changed = deepcopy(data)
            changed["output"][0][key] += 1
            with self.subTest(counter=key), self.assertRaises(ValueError):
                report.check_capacity(changed, "L", 6)

    def test_capacity_server_receipts(self):
        self.build_capacity("single", "Q", 100, 2)
        path = self.args.input/"single"
        client = json.loads((path/"client.json").read_bytes())
        server = json.loads((path/"candidate.json").read_bytes())
        for delta in (0, -2, 77):
            changed = deepcopy(server)
            result = changed["output"][1]
            if delta == 0:
                result["requests"] -= 6
                result["seconds"]["120"] -= 6
            else:
                result["seconds"][str(100+delta)] = result["seconds"].pop("99")
            with self.subTest(delta=delta), self.assertRaises(ValueError):
                report.check_server(changed, "Q", client["output"], "control", 4433, 3, True)

    def test_legacy_proxy_only(self):
        for path in self.args.input.glob("canary/*.json"):
            data = json.loads(path.read_bytes())
            for item in [data, *data["output"]]:
                item.pop("application")
            path.write_text(json.dumps(data))
        self.generate()
        self.args.private /= "other"
        self.args.application = report.REGISTRY
        self.assert_failure("canary", "application mismatch")

    def test_inconsistent_application(self):
        path = self.args.input / "canary/candidate.json"
        data = json.loads(path.read_bytes())
        data["output"][0]["application"] = report.REGISTRY
        path.write_text(json.dumps(data))
        self.assert_failure("canary", "application mismatch")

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
        self.assertEqual(len(failed["intervals"]), 8)
        self.saturation(left=22)
        self.generate()
        result = json.loads((self.args.private/"saturation.report").read_bytes())
        self.assertTrue(result["target_10pct_met"])


if __name__ == "__main__":
    unittest.main()
