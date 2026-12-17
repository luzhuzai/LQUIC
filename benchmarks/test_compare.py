import unittest

from compare import intervals, number, timing_interrupted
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
