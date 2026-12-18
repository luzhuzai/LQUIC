import contextlib
import unittest
from unittest.mock import patch

import netns


class NetnsTests(unittest.TestCase):
    def setUp(self):
        self.case = ("L", "Q", "cubic")
        self.row = dict(Bytes=32768, SHA256="1"*64, Sender="L", Receiver="Q",
                        Controller="cubic", Handshake=1, Elapsed=5_000_000_000,
                        WarmElapsed=1_000_000_000, Client=dict(OS="linux", BootHash="a"),
                        Server=dict(OS="linux", BootHash="a"),
                        Stats=dict(Packets=1024, Window=12000, RTT=10_000_000, Lost=5, Version=1),
                        Relay=dict(Upstream=0, Forwarded=0, Dropped=0, Downstream=0, MinDelay=0))
        self.before = {d: dict(packets=2, drops=1) for d in ("upload", "return")}
        self.after = {d: dict(packets=1024, drops=6) for d in self.before}

    def test_preflight_cases(self):
        self.assertCountEqual(netns.CASES, [
            ("L", "L", cc) for cc in ("newreno", "reno", "cubic", "bbr", "bbr2", "auto")
        ] + [("L", "Q", "cubic"), ("Q", "L", "quic-go-default")])

    def test_require_bidirectional_drops(self):
        netns.check(self.case, 1, self.row, self.before, self.after)
        for direction in self.before:
            for metric in self.before[direction]:
                with self.subTest(direction=direction, metric=metric), self.assertRaises(ValueError):
                    after = {**self.after}
                    after[direction] = {**self.after[direction], metric: self.before[direction][metric]}
                    netns.check(self.case, 1, self.row, self.before, after)

    def test_reject_wrong_path_or_missing_loss(self):
        for changes in (dict(Server=dict(OS="linux", BootHash="other")),
                        dict(Stats=dict(self.row["Stats"], RTT=1_000_000)),
                        dict(Stats=dict(self.row["Stats"], Lost=0)),
                        dict(Relay=dict(self.row["Relay"], Upstream=1))):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                netns.check(self.case, 1, {**self.row, **changes}, self.before, self.after)

    def test_cleanup_only_namespaces_created_by_this_run(self):
        with patch.object(netns.secrets, "token_hex", side_effect=["new", "collision"]), \
                patch.object(netns, "run", side_effect=["", RuntimeError("exists"), ""]) as cmd:
            with self.assertRaisesRegex(RuntimeError, "exists"), contextlib.ExitStack() as stack:
                netns.topology(stack)
            self.assertEqual([call.args[-2:] for call in cmd.call_args_list],
                             [("add", "lquic-new"), ("add", "lquic-collision"), ("del", "lquic-new")])
