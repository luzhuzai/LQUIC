import unittest

from compare import endpoint_pair
from dispatch import analyze, SAMPLE


class DispatchTest(unittest.TestCase):
    def test_endpoints(self):
        for s in "LQ":
            self.assertEqual(endpoint_pair(s, None, None), s)
            self.assertEqual(endpoint_pair(s, s, None), s)
            self.assertEqual(endpoint_pair(s, None, s), s)
        self.assertEqual(endpoint_pair("Q", "L", None), "LQ")
        self.assertEqual(endpoint_pair("Q", None, "L"), "QL")

    def test_slowest_requests_use_matching_timestamps(self):
        # The longest wait belongs to the faster request. Samples from
        # different workers are out of order in the binary file.
        slow = SAMPLE.pack(0, 1000, 2000, 10000)
        fast = SAMPLE.pack(5000, 9000, 9500, 10000)
        result = analyze(fast + slow, 2, 200000)
        self.assertEqual(result["tail_wait_pct"], 10)
        self.assertEqual(result["total_p99_us"], 10)
        self.assertEqual(result["dispatch_p99_us"], 4)
        self.assertEqual(result["exchange_p99_us"], 9)
        self.assertEqual(result["late_slot_pct"], 0)

    def test_invalid_samples(self):
        sample = SAMPLE.pack(0, 100, 200, 300)
        for data, n in [(sample, 2), (sample * 2, 2), (sample[:-1], 1),
                        (SAMPLE.pack(0, 100, 300, 200), 1)]:
            with self.assertRaises(ValueError):
                analyze(data, n, 1000)

    def test_timerfd_cannot_qualify_for_release(self):
        import json
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from check import audit

        args = dict(timerfd=True, warm_seconds=10, seconds=60, rounds=10,
                    rate=9000, samples=False, cases=["rpc"], counters=False, seed=123, histograms=True)
        with TemporaryDirectory() as d:
            root = Path(d)
            (root / "environment.json").write_text(json.dumps({"args": args}))
            trials = []
            for i in range(10):
                for side in "LQ":
                    trials.append(dict(case="rpc", side=side, n=540001, lag_slope_ns_req=0, lag_change_ns=0,
                                       elapsed="60s", exit=0,
                                       **{"round": i, "req/s": 540001 / 60}))
                    (root / f"{i}-rpc-{side}.csv").write_text("upper_us,count\n100,540001\n")
            (root / "trials.jsonl").write_text("\n".join(map(json.dumps, trials)))
            self.assertEqual(audit(root), ({"timerfd diagnostic", "separate client and server processes required"}, set()))
