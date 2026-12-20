"""Replay synthetic procfs and clock observations without accessing a real PID."""
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import unittest
from unittest.mock import MagicMock, patch

if __package__:
    from . import linux_sample as sampler
else:
    import linux_sample as sampler


def process(i, state=b"R", birth=300, rss=45):
    fields = [state] + [b"0"] * 21
    for index, number in ((11, 20+i), (12, 10+i), (19, birth), (21, rss)):
        fields[index] = str(number).encode()
    return b"123 (go ) task\n\xff) " + b" ".join(fields)


def host(i):
    # 20 ticks per step, including 8 idle, 3 iowait. Guest deltas must be ignored.
    return (f"cpu  {100+4*i} {1+i} {5+i} {8*i} {3*i} {i} {i} {i} {3*i} {i}\n"
            "cpu0  0 0 0 0 0 0 0 0\ncpu1  0 0 0 0 0 0 0 0\nintr 123\n").encode()


class SamplerTest(unittest.TestCase):
    def invoke(self, bad_process=None, bad_host=None, late=0, jump=0, start=100, ok=False, series=False):
        proc, machine = MagicMock(), MagicMock()
        proc.__enter__.return_value = proc
        machine.__enter__.return_value = machine
        frames = [process(0)] + [process(i, rss=70 if i == 4 else 45) for i in range(11)]
        ticks = [host(i) for i in range(11)]
        if bad_process is not None:
            frames[5] = bad_process
        if bad_host is not None:
            ticks[5] = bad_host
        proc.read.side_effect = frames
        machine.read.side_effect = ticks
        args = ["sample", "--pid", "123", "--start", str(start), "--seconds", "1"]
        out, err = io.StringIO(), io.StringIO()
        now = 99.5

        def sleep(delay):
            nonlocal now
            now += delay + (late if now > 100.4 else 0)

        with patch.object(sampler, "time") as clock, patch.object(sampler.sys, "argv", args), \
                patch.object(sampler.sys, "platform", "linux"), patch("builtins.open", side_effect=[proc, machine]) as files, \
                patch.object(sampler.os, "sysconf", side_effect={"SC_CLK_TCK": 100, "SC_PAGE_SIZE": 4096}.__getitem__), \
                redirect_stdout(out), redirect_stderr(err):
            clock.time_ns.side_effect = lambda: round((now + (jump if now > 100.4 else 0)) * 1e9)
            clock.monotonic_ns.side_effect = lambda: round((now - 80) * 1e9)
            clock.sleep.side_effect = sleep
            if series:
                return sampler.sample(123, start, 1, keep_series=True)
            if ok:
                sampler.main()
                self.assertEqual([c.args[0] for c in files.call_args_list], ["/proc/123/stat", "/proc/stat"])
                self.assertEqual(machine.read.call_count, 11)
                return json.loads(out.getvalue())
            with self.assertRaises(SystemExit) as failure:
                sampler.main()
            self.assertNotEqual(failure.exception.code, 0)
            self.assertEqual(out.getvalue(), "")

    def test_tick_conversion_peak_and_steady_schedule(self):
        self.assertEqual(self.invoke(ok=True), dict(start=100, end=101, host=dict(
            cpu_us=200000, peak_rss_bytes=70*4096, busy_ticks=90, total_ticks=200)))

    def test_series_has_raw_counters_and_both_boundaries(self):
        result = self.invoke(series=True)
        self.assertEqual(result["ticks_per_sec"], 100)
        points = result["timeline"]
        self.assertEqual(len(points), 11)
        for i, point in enumerate(points):
            self.assertEqual(point, [i*100000000, 30+i*2, (70 if i == 4 else 45)*4096,
                                     106+i*9, 106+i*20])
        self.assertEqual(result["host"], self.invoke(ok=True)["host"])

    def test_process_changes(self):
        for frame in (b"", OSError(), KeyboardInterrupt(), process(4, birth=301), process(4, state=b"Z"),
                      process(4, state=b"T"), process(4, rss=0), process(1)):
            with self.subTest(frame=frame):
                self.invoke(bad_process=frame)

    def test_host_changes(self):
        for frame in (b"", b"cpu 1 2 3\n", host(5).replace(b"cpu1", b"cpu2"), host(5).split(b"cpu1")[0],
                      host(4), host(3)):
            with self.subTest(frame=frame):
                self.invoke(bad_host=frame)

    def test_clock_discontinuities(self):
        self.invoke(late=0.11)
        self.invoke(jump=2)
        self.invoke(jump=-2)
        self.invoke(start=99)


if __name__ == "__main__":
    unittest.main()
