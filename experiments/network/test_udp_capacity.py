"""Run with python3 -m unittest discover -s experiments/network -p test_udp_capacity.py."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

if __package__:
    from . import sample_interface, udp_capacity
else:
    import sample_interface
    import udp_capacity


class CapacityTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tx = Path(temp.name) / "tx.jsonl"
        self.rx = Path(temp.name) / "rx.jsonl"
        self.samples(self.tx, 1000)
        self.samples(self.rx, 800, skew=0.01)

    @staticmethod
    def samples(path, rate, skew=0, count=22, modify=None):
        # Traffic begins at sample 10 and ends at sample 14. Samples
        # beyond this point are idle, even in a two-stream capture.
        with path.open("w", encoding="utf-8") as out:
            for i in range(count):
                elapsed = min(4, max(0, i-10))
                packets = elapsed * rate
                dev = [0] * 16
                dev[0:2] = dev[8:10] = [packets * 1514, packets]
                udp = dict(OutDatagrams=packets, SndbufErrors=0, NoPorts=0,
                           InDatagrams=packets-elapsed, InErrors=elapsed,
                           RcvbufErrors=elapsed)
                row = [100 + i * 1.01 + skew, dev, udp]
                if modify:
                    modify(i, row)
                print(json.dumps(row), file=out)

    def result(self, **kwargs):
        return udp_capacity.analyze(self.tx, self.rx, 16, 1472, 1602, **kwargs)

    def test_shared_interface_and_idle_tail(self):
        result = self.result(streams=2)
        self.assertEqual((result["first_sample"], result["last_sample"]), (10, 14))
        self.assertEqual(result["streams"], 2)
        self.assertEqual(result["rx"], self.result()["rx"])
        self.assertEqual(result["tx"]["packets"], 4000)
        self.assertEqual(result["rx"]["bytes"], 3200 * 1514)
        self.assertAlmostEqual(result["rx"]["pps"], 800 / 1.01)
        self.assertAlmostEqual(result["rx_udp_ceiling_mbps"], 800 * 1472 * 8e-6 / 1.01)
        self.assertAlmostEqual(result["required_rx_mbps"], 1602 * 1514 / 1472)
        self.assertEqual(result["rx"]["udp"]["RcvbufErrors"], 4)
        self.assertEqual(result["rx"]["udp"]["InErrors"], 4)
        self.assertEqual(result["rx"]["drops"], 0)

    def test_overlap_and_duration(self):
        self.samples(self.rx, 800, skew=1)
        with self.assertRaisesRegex(ValueError, "sampling times"):
            self.result()
        self.samples(self.rx, 800, count=14)
        with self.assertRaisesRegex(ValueError, "incomplete"):
            self.result()
        self.samples(self.rx, 800)
        with self.assertRaisesRegex(ValueError, "idle TX"):
            udp_capacity.analyze(self.tx, self.rx, 18, 1472, 1602)

    def test_counter_reset_and_missing_data(self):
        def reset(i, row):
            if i == 13:
                row[1][0] = 0
        self.samples(self.rx, 800, modify=reset)
        with self.assertRaisesRegex(ValueError, "reset"):
            self.result()
        self.rx.write_text("invalid\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "invalid sample"):
            self.result()

    def test_snapshot(self):
        root = self.tx.parent
        (root / "dev").write_text("  eth01: 10 20\n  eth0: " +
                                 " ".join(map(str, range(16))) + "\n")
        (root / "snmp").write_text("UdpLite: X\nUdp: InDatagrams NoPorts\nUdp: 32 5\n")
        fields, udp = sample_interface.snapshot("eth0", root)
        self.assertEqual(fields, list(range(16)))
        self.assertEqual(udp, {"InDatagrams": 32, "NoPorts": 5})
        with self.assertRaisesRegex(ValueError, "missing interface"):
            sample_interface.snapshot("eth", root)
        (root / "snmp").write_text("Udp: InDatagrams NoPorts\nUdp: 32\n")
        with self.assertRaisesRegex(ValueError, "invalid UDP"):
            sample_interface.snapshot("eth0", root)

    def test_cli(self):
        result = subprocess.check_output([
            sys.executable, udp_capacity.__file__, "--tx", str(self.tx),
            "--rx", str(self.rx), "--duration", "16", "--payload", "1472",
            "--target-mbps", "1602", "--streams", "2"])
        self.assertEqual(json.loads(result), self.result(streams=2))


if __name__ == "__main__":
    unittest.main()
