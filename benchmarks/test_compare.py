import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from check import audit
from compare import intervals, number, rss_upper, timing_interrupted
from curve import capacities, stable


def row(side, rate, lag=0):
    return dict(side=side, completed=60*rate+1, n=60*rate+1, exit=0,
                elapsed="1m0.0001s", lag_slope_ns_req=lag, lag_change_ns=2e6,
                **{"req/s": rate, "round": 0, "case": "rpc"})


class Comparison(unittest.TestCase):
    def test_durations(self):
        self.assertEqual(number("1m2.125s"), 62125000)
        self.assertEqual(number("1.04ms"), 1040)
        self.assertEqual(number("1µs"), 1)
        self.assertEqual(number("876ns"), .876)

    def test_interrupted_timing(self):
        self.assertTrue(timing_interrupted(1_900_000_000_000, 70_000_000_000))
        self.assertTrue(timing_interrupted(60_000_000_000, 70_000_000_000))
        self.assertFalse(timing_interrupted(70_000_000_000, 70_000_000_200))
        left = dict(row("L", 1000), timing_interrupted=True)
        with self.assertRaises(ValueError):
            list(intervals([left, row("Q", 1000)], 0))

    def test_rss_rounds_only_the_final_bound(self):
        for value, want in [(1.01009599, "1.010"), (1.010499999, "1.010"),
                            (1.0105, "1.011"), (1.01050001, "1.011")]:
            self.assertEqual(str(rss_upper(value)), want)
        for bad in (float("nan"), float("inf"), 0, -1):
            with self.assertRaises(ValueError):
                rss_upper(bad)

    def test_pair_order(self):
        pair = [row("Q", 40000), row("L", 50000)]
        self.assertEqual(list(intervals(pair, 123))[0][-3:], (1.25, 1.25, 1.25))
        for invalid in (pair[:1], pair + pair[:1]):
            with self.assertRaises(ValueError):
                list(intervals(invalid, 123))

    def test_capacity_requires_evidence_on_both_sides(self):
        a = (20000, [row("Q", 20000), row("L", 20000)])
        b = (40000, [row("Q", 40000, 10), row("L", 40000)])
        c = (60000, [row("Q", 60000, 10), row("L", 60000, 10)])
        self.assertEqual(capacities([a, b, c]), {"L": 40000, "Q": 20000})
        for incomplete in ([a, b], [b, c], [a, c, b]):
            with self.assertRaises(ValueError):
                capacities(incomplete)

    def test_missing_or_unscheduled_work(self):
        trial = row("L", 20000)
        for change in ({"completed": 10}, {"exit": 1}, {"elapsed": "59s"}, {"req/s": 19000}):
            self.assertFalse(stable({**trial, **change}, 20000))


class ReleaseAudit(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)

    def measure(self, rate=9000, split=True, change=None):
        args = dict(cases=["rpc"], rounds=10, rate=rate, warm_seconds=10, seconds=60,
                    split=split, histograms=True, samples=False, counters=False, seed=9369)
        (self.root / "environment.json").write_text(json.dumps({"args": args}))
        with (self.root / "trials.jsonl").open("w") as out:
            for i in range(10):
                for side in "LQ":
                    value = 90 if side == "L" else 100
                    trial = row(side, rate or (1100 if side == "L" else 1000))
                    # For saturation the initial n is unrelated to the measured count.
                    # Equal CPU seconds should win when more requests are completed.
                    if not rate:
                        trial["n"] = 10000
                    cpu = value / 10 if rate else 10
                    trial.update(round=i, p50=value, p99=2 * value, cpu_s=cpu,
                                 client_cpu_s=cpu, server_cpu_s=cpu, cpu_unit=2 * cpu / trial["completed"],
                                 client_rss=value, server_rss=value, rss=2 * value)
                    if change and side == "L":
                        change(trial)
                    print(json.dumps(trial), file=out)
                    (self.root / f"{i}-rpc-{side}.csv").write_text(
                        f"upper_us,count\n{trial['p50']},{trial['completed']-10000}\n{trial.get('p99', 200)},10000\n")
        with contextlib.redirect_stdout(io.StringIO()):
            return audit(self.root)

    def test_strict_improvement(self):
        for rate in (0, 9000):
            self.assertEqual(self.measure(rate), (set(), set()))
        self.assertEqual(self.measure(split=False), ({"separate client and server processes required"}, set()))

    def test_equal_throughput_fails(self):
        def tie(r):
            r.update(completed=60001, cpu_unit=20 / 60001, **{"req/s": 1000})
        _, failed = self.measure(rate=0, change=tie)
        self.assertIn("rpc req/s lower bound 1.000000 <= 1", failed)

    def test_latency_requires_strict_upper_bound_even_if_median_wins(self):
        def unstable(r):
            if r["round"] < 4:
                r.update(p50=100, p99=200)
        _, failed = self.measure(change=unstable)
        self.assertEqual(failed, {"rpc p50 upper bound 1.000000 >= 1", "rpc p99 upper bound 1.000000 >= 1"})

    def test_endpoint_regression_cannot_hide_behind_better_total(self):
        for endpoint in ("client", "server"):
            def tie(r):
                r.update({endpoint + "_cpu_s": 10, endpoint + "_rss": 102})
                r.update(cpu_s=r["client_cpu_s"], cpu_unit=19 / r["completed"], rss=192)
            _, failed = self.measure(change=tie)
            self.assertEqual(failed, {f"rpc {endpoint}_cpu_unit upper bound 1.000000 >= 1",
                                      f"rpc {endpoint}_rss rounded upper bound 1.020 > 1.010"})

    def test_rss_allows_one_percent_including_the_boundary(self):
        def at_limit(r):
            r.update(client_rss=101, server_rss=101, rss=202)
        for rate in (0, 9000):
            self.assertEqual(self.measure(rate=rate, change=at_limit), (set(), set()))

    def test_rss_rounding_does_not_relax_cpu(self):
        def close(r):
            r.update(client_rss=102, server_rss=100, rss=202,
                     client_cpu_s=10.0001, cpu_s=10.0001, cpu_unit=19.0001 / r["completed"])
        _, failed = self.measure(change=close)
        self.assertEqual(failed, {"rpc client_cpu_unit upper bound 1.000010 >= 1",
                                  "rpc client_rss rounded upper bound 1.020 > 1.010"})

    def test_total_is_also_a_gate(self):
        def regression(r):
            r.update(cpu_s=10, client_cpu_s=10, server_cpu_s=10, cpu_unit=20 / r["completed"],
                     client_rss=102, server_rss=101, rss=203)
        _, failed = self.measure(change=regression)
        self.assertIn("rpc cpu_unit upper bound 1.000000 >= 1", failed)
        self.assertIn("rpc rss rounded upper bound 1.015 > 1.010", failed)

    def test_missing_or_inconsistent_load_is_invalid(self):
        for change in (lambda r: r.pop("server_cpu_s"), lambda r: r.pop("client_rss"),
                       lambda r: r.update(client_cpu_s="nan"), lambda r: r.update(server_rss=-1),
                       lambda r: r.update(cpu_s=4), lambda r: r.update(cpu_unit=.01),
                       lambda r: r.update(rss=123), lambda r: r.update(output="cpu_s=8")):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "invalid endpoint"):
                self.measure(change=change)

    def test_missing_percentile_is_invalid(self):
        with self.assertRaisesRegex(ValueError, "missing paired metrics"):
            self.measure(change=lambda r: r.pop("p99"))

    def test_nonfinite_timing_is_invalid(self):
        with self.assertRaisesRegex(ValueError, "elapsed"):
            self.measure(change=lambda r: r.update(elapsed="nan"))
        with self.assertRaisesRegex(ValueError, "dispatch"):
            self.measure(change=lambda r: r.update(lag_change_ns="nan"))
