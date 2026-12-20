import json
import random
import tempfile
import unittest
from pathlib import Path

from check_matrix import SCENARIOS, validate_matrix


class Matrix(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.roots = []
        self.sha = "e" * 40
        for case, rate in sorted(SCENARIOS):
            root = Path(tmp.name) / f"{case}-{rate}"
            root.mkdir()
            self.roots.append(root)
            args = dict(procs=2, rounds=10, seconds=60, warm_seconds=10, connections=1, rate=rate,
                        split=True, histograms=True, seed=9369, counters=False, cases=[case])
            meta = dict(head=self.sha, source="f"*64, modules="github.com/quic-go/quic-go v0.66.0",
                        toolchain="go version go1.27.5 linux/amd64", args=args)
            (root / "environment.json").write_text(json.dumps(meta))
            rng = random.Random(args["seed"])
            n = rate * 60 + 1 if rate else 600000
            with (root / "trials.jsonl").open("w") as f:
                for i in range(10):
                    for side in rng.sample(["L", "Q"], 2):
                        row = dict(case=case, round=i, side=side, client=side, server=side, c=16, n=n if rate else 10000, completed=n,
                                   body=1024 if case == "rpc" else 65536, rate=rate, elapsed="1m0s",
                                   p50="100µs", p99="1ms", timing_interrupted=False, **{"req/s": round(n/60, 2)})
                        row.update(cpu_s="30", client_cpu_s="30", server_cpu_s="30", cpu_unit=60/n,
                                   client_rss="2000000", server_rss="3000000", rss=5000000,
                                   output=f"cpu_s=30 server_cpu_s=30 client_rss=2000000 server_rss=3000000 completed={n}")
                        print(json.dumps(row), file=f)
                        (root / f"{i}-{case}-{side}.csv").write_text(f"upper_us,count\n100,{n-10000}\n1000,10000\n")

    def test_complete_and_missing(self):
        validate_matrix(self.roots, self.sha)
        for bad in (self.roots[:-1], self.roots + self.roots[:1]):
            with self.assertRaises(ValueError):
                validate_matrix(bad, self.sha)
        with self.assertRaises(ValueError):
            validate_matrix(self.roots, "1"*40)

    def test_consistent_but_wrong_source(self):
        validate_matrix(self.roots, self.sha, "f"*64)
        with self.assertRaisesRegex(ValueError, "source digest"):
            validate_matrix(self.roots, self.sha, "a"*64)

    def test_wrong_input(self):
        root = self.roots[0]
        env = root / "environment.json"
        meta = json.loads(env.read_text())
        for change in (dict(source="0"*64), dict(args=dict(meta["args"], timerfd=True))):
            env.write_text(json.dumps({**meta, **change}))
            with self.assertRaises(ValueError):
                validate_matrix(self.roots, self.sha)
        env.write_text(json.dumps(meta))
        path = root / "trials.jsonl"
        lines = path.read_text().splitlines()
        first = json.loads(lines[0])
        for change in (dict(client="LQ"), dict(p99="1.1ms"), dict(c=8), {"req/s": 1},
                       dict(output=""), dict(client_rss="1000000", rss=4000000), dict(cpu_unit=0)):
            path.write_text("\n".join([json.dumps({**first, **change}), *lines[1:]]))
            with self.assertRaises(ValueError):
                validate_matrix(self.roots, self.sha)
