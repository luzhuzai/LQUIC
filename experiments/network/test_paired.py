import unittest

import paired


class EvidenceTests(unittest.TestCase):
    def setUp(self):
        self.row = dict(Bytes=32768, SHA256="1"*64, side="L", Sender="L", Receiver="L",
                        Controller="cubic", cc="cubic", version=1, timing_interrupted=False,
                        Stats=dict(Packets=32, Window=12000, RTT=50000000, Lost=1, Version=1),
                        delay_ms=50, loss=.01, Handshake=1, Elapsed=60_000_000_000,
                        WarmElapsed=10_000_000_000,
                        Relay=dict(Upstream=100, Forwarded=99, Dropped=1, Downstream=10,
                                   MinDelay=50_000_000))
        for i, host in enumerate(("Server", "Client")):
            self.row[host] = dict(OS="linux", Arch="amd64", Go="go1.27.5", Procs=2,
                                  Dirty=False, Revision="abc", BootHash=str(i)*64)

    def test_reject_diagnostic_credit(self):
        self.row["Server"]["BulkReceive"] = True
        with self.assertRaisesRegex(ValueError, "receiver configuration"):
            paired.check(self.row, "abc", False)

    def test_controls(self):
        paired.check(self.row, "abc", False)
        for changes in (dict(BootHash="1"*64), dict(OS="darwin"), dict(Dirty=True),
                        dict(Revision="other"), dict(BootHash=""), dict(Go=""),
                        dict(Procs=0), dict(Arch="")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                paired.check(dict(self.row, Server={**self.row["Server"], **changes}), "abc", False)

    def test_missing_measurement(self):
        for changes in (dict(Elapsed=0), dict(WarmElapsed=0), dict(Bytes=0), dict(Bytes=32767),
                        dict(Bytes=float("nan")), dict(version=2), dict(Receiver="Q"),
                        dict(Controller="newreno"), dict(timing_interrupted=True), dict(SHA256="")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                paired.check({**self.row, **changes}, "abc", False)

    def test_auto_requires_consistent_active_controller_and_switch_count(self):
        row = dict(self.row, cc="auto", Controller="auto")
        for active, switches in (("newreno", 0), ("bbr", 1), ("newreno", 2), ("bbr", 3)):
            stats = dict(row["Stats"], ActiveController=active, Switches=switches)
            paired.check(dict(row, Stats=stats), "abc", False)
        for fields in (dict(Switches=0), dict(ActiveController="newreno"),
                       dict(ActiveController="bbr", Switches=0),
                       dict(ActiveController="newreno", Switches=1),
                       dict(ActiveController="bbr2", Switches=1),
                       dict(ActiveController="bbr", Switches=-1),
                       dict(ActiveController="newreno", Switches=1 << 64),
                       dict(ActiveController="bbr", Switches=True),
                       dict(ActiveController="bbr", Switches=1.0)):
            with self.subTest(fields), self.assertRaises(ValueError):
                paired.check(dict(row, Stats={**row["Stats"], **fields}), "abc", True)

    def test_relay(self):
        for changes in (dict(Forwarded=98), dict(Forwarded=0), dict(Downstream=0), dict(Dropped=0),
                        dict(MinDelay=49_999_999), dict(Forwarded=100)):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                paired.check(dict(self.row, Relay={**self.row["Relay"], **changes}), "abc", False)
        with self.assertRaises(ValueError):
            paired.check(dict(self.row, delay_ms=0, loss=0), "abc", False)
