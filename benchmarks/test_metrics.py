import random
import unittest

from compare import endpoint_metrics, intervals, paired_interval


class ResourceMetrics(unittest.TestCase):
    def setUp(self):
        self.row = dict(client_cpu_s="2.5", server_cpu_s="4.5",
                        client_rss="1200", server_rss="2400", n="10", completed="20")

    def test_verified_count_and_bulk_units(self):
        self.assertEqual(endpoint_metrics(self.row), dict(
            client_cpu_unit=.125, server_cpu_unit=.225, cpu_unit=.35,
            client_rss=1200, server_rss=2400, rss=3600))
        for directions in (1, 2):
            bulk = dict(self.row, mbps=1000, n="4", body=str(1 << 28), directions=str(directions))
            del bulk["completed"]
            metrics = endpoint_metrics(bulk)
            self.assertEqual(metrics["cpu_unit"], 7 / directions)
            self.assertEqual(metrics["client_cpu_unit"], 2.5 / directions)
            self.assertEqual(metrics["server_cpu_unit"], 4.5 / directions)

    def test_invalid_measurements(self):
        for key in ("client_cpu_s", "server_cpu_s", "client_rss", "server_rss", "completed"):
            for bad in (True, None, "NaN", "-1", "0", "inf"):
                with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                    endpoint_metrics({**self.row, key: bad})
        with self.assertRaises(ValueError):
            endpoint_metrics(dict(self.row, mbps=100, directions=3, body="100"))

    def test_paired_ratios_and_sampling(self):
        # Pairing precedes resampling. Here the median of ratios differs
        # from the ratio of medians.
        self.assertEqual(paired_interval([2, 12, 20], [1, 10, 4], random.Random(1)),
                         (12, 4, 2, 1.2, 5))
        for left, right in (([], []), ([1], [1, 2]), ([0], [1]), ([1], [float("nan")])):
            with self.assertRaises(ValueError):
                paired_interval(left, right, random.Random(1))

    def test_endpoint_reporting_preserves_existing_intervals(self):
        rows = [dict(case=case, round=i, side=side, exit=0, rss=3600, cpu_unit=.35,
                     **{"req/s": 200 + i if side == "L" else 200})
                for case in ("h3", "rpc") for i in range(10) for side in "LQ"]
        old = list(intervals(rows, 9369))
        split = list(intervals([{**row, **self.row} for row in rows], 9369))
        self.assertEqual([r for r in split if r[1] in ("req/s", "rss", "cpu_unit")], old)
        self.assertEqual(len(split), len(old) + 2 * 4)
