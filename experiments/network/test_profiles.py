from copy import deepcopy
import unittest

import profiles


REVISION = "a" * 40


def example(block, cc, profile="loss"):
    host = dict(OS="linux", Dirty=False, Revision=REVISION, BootHash="1"*64, Procs=2)
    side = "Q" if cc == profiles.BASELINE else "L"
    row = dict(Bytes=32768 if side == "Q" else 65536, SHA256="1"*64, Sender=side, Receiver=side,
               Controller=cc, Handshake=1, Elapsed=10_025_000_000, WarmElapsed=2_000_000_000,
               Client=host, Server=host.copy(),
               Stats=dict(Packets=1024, Window=12000, RTT=80_000_000, Lost=5, Version=1),
               Relay=dict(Upstream=0, Forwarded=0, Dropped=0, Downstream=0, MinDelay=0))
    if cc == "auto":
        row["Stats"].update(ActiveController="bbr" if block == 1 else "newreno", Switches=min(block, 2))
    before = {d: dict(packets=0, drops=0) for d in ("upload", "return")}
    after = {d: dict(packets=1024, drops=6) for d in before}
    return dict(exit=0, timing_interrupted=False, trial=row, profile=profile, block=block,
                options=profiles.options(profile), cc=cc, before=before, after=after)


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.records = [example(*case) for case in profiles.schedule()]

    def test_schedule_and_statistics(self):
        self.assertEqual(len(self.records), 70)
        for block in range(10):
            cases = [r["cc"] for r in self.records if r["block"] == block]
            self.assertCountEqual(cases, ["newreno", "reno", "cubic", "bbr", "bbr2", "auto", "quic-go-default"])
        report = profiles.summarize(self.records, REVISION, "loss")
        self.assertTrue(report["diagnostic_only"])
        self.assertEqual(report["drops"], {"upload": 420, "return": 420})
        auto = report["results"]["auto"]
        self.assertEqual(auto["switched_uploads"], 9)
        self.assertEqual(auto["total_switches"], 17)
        self.assertEqual(auto["finished_on_bbr"], 1)
        self.assertEqual(report["results"]["reno"], dict(
            median_mbps=65536*8000/10_025_000_000, median_drain_ms=25, iqr_mbps=0, median_paired_ratio=2))

    def test_no_dropping_failed_slow_or_duplicate_samples(self):
        for records in (self.records[:-1], self.records[::-1], self.records[:-1] + self.records[:1]):
            with self.assertRaises(ValueError):
                profiles.summarize(records, REVISION, "loss")
        for change in ({"error": "failed"}, {"timing_interrupted": True}, {"exit": 1},
                       {"options": profiles.options("short")}, {"profile": "short"}):
            with self.subTest(change), self.assertRaises(ValueError):
                profiles.summarize([dict(self.records[0], **change)] + self.records[1:], REVISION, "loss")

    def test_require_verified_receipts(self):
        for path, value in [
                (("Controller",), "other"), (("SHA256",), "x"), (("WarmElapsed",), 1),
                (("Elapsed",), 9_999_999_999), (("Stats", "RTT"), 3), (("Stats", "Version"), 2),
                (("Client", "Dirty"), True), (("Server", "Revision"), "b"*40),
                (("Client", "OS"), "darwin"), (("Server", "BootHash"), "2"*64)]:
            record = deepcopy(self.records[0])
            target = record["trial"]
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            with self.subTest(path), self.assertRaises(ValueError):
                profiles.check(record, REVISION, "loss", record["block"], record["cc"])
        with self.assertRaises(ValueError):
            profiles.summarize(self.records, "b"*40, "loss")

    def test_require_bidirectional_traffic_and_aggregate_drops(self):
        for record in self.records:
            record["after"]["return"]["drops"] = 0
        with self.assertRaisesRegex(ValueError, "drops"):
            profiles.summarize(self.records, REVISION, "loss")
        self.records[0]["after"]["return"]["packets"] = 0
        with self.assertRaisesRegex(ValueError, "counters"):
            profiles.summarize(self.records, REVISION, "loss")

    def test_bulk_requires_its_own_verified_receipt(self):
        self.assertEqual(profiles.options("long"), profiles.options("long-bulk"))
        record = example(0, "reno", "long-bulk")
        with self.assertRaisesRegex(ValueError, "receiver configuration"):
            profiles.check(record, REVISION, "long-bulk", 0, "reno")
        record["trial"]["Server"]["BulkReceive"] = True
        profiles.check(record, REVISION, "long-bulk", 0, "reno")
        record["profile"] = "long"
        with self.assertRaisesRegex(ValueError, "receiver configuration"):
            profiles.check(record, REVISION, "long", 0, "reno")
        profiles.check(example(0, profiles.BASELINE, "long-bulk"), REVISION, "long-bulk", 0, profiles.BASELINE)

    def test_clean_profile_allows_zero_drops(self):
        records = [example(*case, profile="short") for case in profiles.schedule()]
        for record in records:
            for direction in record["after"].values():
                direction["drops"] = 0
        profiles.summarize(records, REVISION, "short")
