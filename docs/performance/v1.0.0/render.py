"""Draw both README figures from the pinned paired summaries. No external packages."""
import argparse
import json
from html import escape
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = json.loads((HERE / "metrics.json").read_text(encoding="utf-8"))
INK, MUTED, GRID = "#112841", "#405670", "#d6e1eb"
GREEN, BLUE, PURPLE = "#007363", "#245ac2", "#6a41a8"
CASES = [
    ("raw-0", "QUIC", "64 KiB", 0),
    ("h3-0", "HTTP/3", "64 KiB", 0),
    ("rpc-0", "HTTP/3", "1 KiB", 0),
    ("h3-480", "HTTP/3", "64 KiB", 480),
    ("rpc-9000", "HTTP/3", "1 KiB", 9000),
]


def pct(ratio):
    return f"{ratio - 1:+.2%}".replace("-", "−")


def bounds(case, metric):
    _, _, mid, lo, hi = DATA["results"][case][metric]
    if not 0 < lo <= mid <= hi:
        raise ValueError(f"invalid interval for {case} {metric}")
    return mid, lo, hi


class Figure:
    def __init__(self, title, description, height):
        self.parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="928" height="{height}" '
            f'viewBox="0 0 928 {height}" role="img" aria-labelledby="title desc">',
            f'<title id="title">{escape(title)}</title>',
            f'<desc id="desc">{escape(description)}</desc>',
            '<g font-family="Arial, Helvetica, sans-serif" fill="#112841">',
            f'<rect width="928" height="{height}" fill="#ffffff"/>',
        ]
        self.text(28, 44, title, 30, INK, 700)
        self.text(900, 41, "LINUX LOOPBACK", 16, MUTED, 700, "end")
        self.text(28, 77, f'LQUIC vs {DATA["baseline"]}   ·   {DATA["pairs"]} pairs per workload   ·   0% means equal', 19, MUTED)

    def text(self, x, y, value, size=18, color=INK, weight=400, anchor="start"):
        self.parts.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" '
                          f'fill="{color}" text-anchor="{anchor}">{escape(value)}</text>')

    def line(self, x1, y1, x2, y2, color=GRID, width=1):
        self.parts.append(f'<path d="M{x1} {y1}L{x2} {y2}" stroke="{color}" '
                          f'stroke-width="{width}"/>')

    def interval(self, x, y, lo, hi, color):
        self.line(lo, y, hi, y, color, 3)
        for edge in (lo, hi):
            self.line(edge, y-6, edge, y+6, color, 2)
        self.parts.append(f'<circle cx="{x}" cy="{y}" r="5" fill="{color}"/>')

    def svg(self):
        return "\n".join(self.parts + ["</g>", "</svg>", ""])


def speed():
    f = Figure("Throughput and HTTP/3 latency",
               "Bars show the median paired change relative to quic-go. "
               "Throughput improves to the right and latency improves to the left.", 588)
    f.text(28, 123, "Workload", 17, MUTED, 700)
    f.text(666, 123, "Median", 17, MUTED, 700, "end")
    f.text(900, 123, "95% confidence interval", 17, MUTED, 700, "end")
    origin = 355
    for tick in (-40, -20, 0, 20, 40, 60):
        x = origin + 3 * tick
        f.text(x, 123, f"{tick:+d}%".replace("-", "−") if tick else "0%", 15, MUTED, 400, "middle")
        for start, end in ((194, 331), (394, 572)):
            f.line(x, start, x, end, GRID if tick else MUTED, 1 if tick else 2)
    f.line(28, 139, 900, 139)
    f.text(28, 174, "Full load   /   Throughput in requests per second   /   Higher is better", 19, GREEN, 700)
    f.line(28, 345, 900, 345)
    f.text(28, 378, "Fixed load   /   Latency in microseconds   /   Lower is better", 19, BLUE, 700)

    def row(case, metric, label, y, color):
        mid, lo, hi = bounds(case, metric)
        f.text(28, y+6, label, 19, INK, 700)
        f.line(origin, y, round(origin + (mid - 1)*300, 2), y, color, 17)
        f.text(666, y+7, pct(mid), 21, color, 700, "end")
        f.text(900, y+6, f"{pct(lo)} to {pct(hi)}", 18, MUTED, 400, "end")

    for i, (case, protocol, body, _) in enumerate(CASES[:3]):
        row(case, "req/s", f"{protocol}  {body}", 216 + 46*i, GREEN)
    for i, (case, _, body, rate) in enumerate(CASES[3:]):
        for j, metric in enumerate(("p50", "p99")):
            row(case, metric, f"{metric.upper()}   {body} · {rate:,}/s", 419 + 90*i + 42*j, BLUE)
    return f.svg()


def memory():
    f = Figure("Peak RSS by endpoint",
               "Dots show the median paired change in peak resident memory with 95% intervals. "
               "Rows distinguish client, server and sum of peaks. Lower is better.", 818)
    endpoints = (("client_rss", "Client", BLUE), ("server_rss", "Server", GREEN), ("rss", "Sum", PURPLE))
    for i, (_, name, color) in enumerate(endpoints):
        x = 48 + i*158
        f.interval(x, 115, x-20, x+20, color)
        f.text(x+32, 121, name)
    f.text(900, 121, "Lower is better", 18, INK, 700, "end")
    f.line(28, 141, 900, 141)
    f.text(28, 171, "Workload", 17, MUTED, 700)
    f.text(200, 171, "Peak", 17, MUTED, 700)
    f.text(666, 171, "Median", 17, MUTED, 700, "end")
    f.text(900, 171, "95% confidence interval", 17, MUTED, 700, "end")
    origin = 450
    for tick in (-10, -5, 0, 5):
        x = origin + 15*tick
        f.text(x, 171, f"{tick:+d}%".replace("-", "−") if tick else "0%", 16, MUTED, 400, "middle")
        f.line(x, 184, x, 751, GRID if tick else MUTED, 1 if tick else 2)
    for i, (case, protocol, body, rate) in enumerate(CASES):
        y = 208 + 115*i
        f.text(28, y+10, f"{protocol}  {body}", 19, INK, 700)
        f.text(28, y+39, f"{rate:,} req/s" if rate else "Full load", 18, MUTED)
        for j, (metric, name, color) in enumerate(endpoints):
            cy = y + j*33
            mid, lo, hi = bounds(case, metric)
            f.text(200, cy+6, name)
            xs = [round(origin + 1500*(v-1), 2) for v in (mid, lo, hi)]
            f.interval(xs[0], cy, xs[1], xs[2], color)
            f.text(666, cy+6, pct(mid), 19, color, 700, "end")
            f.text(900, cy+6, f"{pct(lo)} to {pct(hi)}", 18, MUTED, 400, "end")
        f.line(28, y+90, 900, y+90)
    f.text(28, 792, "Sum adds the two independent process peaks. All changes are relative to quic-go.", 17, MUTED)
    return f.svg()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the SVG files differ from the data")
    args = parser.parse_args()
    for name, svg in (("throughput-latency.svg", speed()), ("peak-rss.svg", memory())):
        path = HERE / name
        if args.check:
            if path.read_bytes() != svg.encode("utf-8"):
                raise SystemExit(f"stale chart: {name}")
        else:
            path.write_bytes(svg.encode("utf-8"))
