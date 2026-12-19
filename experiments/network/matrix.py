"""Exercise the two-host QUIC upload matrix, audit it or qualify fixed controller/path pairs."""
import argparse
import ipaddress
import json
import random
import re
from pathlib import Path

import paired
from evidence import CONTROLLERS


APPLICABLE = {
    "direct": ("newreno", "reno", "cubic", "auto"),
    "impaired": ("bbr", "bbr2", "auto"),
}


def cases(delay_ms, loss):
    if type(delay_ms) is not int or not 0 < delay_ms <= 1000 or not 0 < loss < 1:
        raise ValueError("the impaired path requires both delay and loss")
    for version in (1, 2):
        for path, delay, rate in (("direct", 0, 0.0), ("impaired", delay_ms, loss)):
            # Check the cross-implementation paths before timing each controller.
            for name in ("interop", *CONTROLLERS):
                interop = name == "interop"
                yield f"v{version}-{path}-{name}", interop, dict(
                    version=version, delay_ms=delay, loss=rate, cc="cubic" if interop else name)


def audit(out, revision):
    """Use raw receipts, never previously recorded goodput or pass/fail summaries."""
    return _audit(out, revision, qualification=False)


def _audit(out, revision, *, qualification):
    meta = json.loads((out / "environment.json").read_text())
    if (meta["smoke"] is not False or meta["revision"] != revision
            or not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", revision)):
        raise ValueError("need a formal run of the specified commit")
    host = ipaddress.ip_address(meta["host"])
    host = getattr(host, "ipv4_mapped", None) or host
    if host.is_loopback or host.is_unspecified or host.is_multicast:
        raise ValueError("invalid two-host address")
    if qualification:
        for key, value in dict(delay_ms=25, loss=.01, seed=9369).items():
            if type(meta.get(key)) is not type(value) or meta[key] != value:
                raise ValueError(f"qualification requires {key}={value}")
        labels = {label for label, _, _ in cases(25, .01)}
        if {p.parent.name for p in out.glob("*/trials.jsonl")} != labels:
            raise ValueError("missing or unexpected trial files")
    endpoints, scenarios, interop_count, uploads = None, {}, 0, 0
    for label, interop, settings in cases(meta["delay_ms"], meta["loss"]):
        folder = out / label
        config = json.loads((folder / "environment.json").read_text())
        for key, value in dict(meta, **settings, interop=interop).items():
            # Output paths may change when a run is archived.
            if key == "out":
                continue
            if config[key] != value or (qualification and type(config[key]) is not type(value)):
                raise ValueError(f"{label}: unexpected {key}")
        rows = [json.loads(line) for line in (folder / "trials.jsonl").read_text().splitlines()]
        rounds = 1 if interop else 10
        if len(rows) != 2 * rounds:
            raise ValueError(f"{label}: incomplete or duplicate evidence")
        rng = random.Random(meta["seed"])
        for i in range(rounds):
            for j, side in enumerate(rng.sample("LQ", 2)):
                row = rows[2*i+j]
                expected = dict(settings, seed=meta["seed"]+i, round=i, side=side, exit=0,
                                case="interop" if interop else "up", timing_interrupted=False)
                if any(type(row[k]) is not type(v) or row[k] != v for k, v in expected.items()):
                    raise ValueError(f"{label}: wrong trial settings, order or status")
                paired.check(row, revision, False, interop=interop)
                if qualification and row.get("error"):
                    raise ValueError(f"{label}: failed trial")
                if qualification and row["Controller"] != "auto":
                    stats = row["Stats"]
                    if (stats.get("ActiveController") != row["Controller"]
                            or type(stats.get("Switches")) is not int or stats["Switches"] != 0):
                        raise ValueError(f"{label}: inconsistent controller stats")
                machines = row["Client"], row["Server"]
                if endpoints is None:
                    endpoints = machines
                if endpoints != machines:
                    raise ValueError(f"{label}: endpoint or runtime configuration changed")
                row["mbps"] = row["Bytes"] * 8000 / row["Elapsed"]
        uploads += len(rows)
        if interop:
            interop_count += len(rows)
        else:
            scenarios[label] = paired.summarize(rows, meta["seed"])
    report = dict(revision=revision, verified_interop_uploads=interop_count, scenarios=scenarios,
                  passes_upload_matrix=all(s["passes_5pct_margin"] for s in scenarios.values()))
    if qualification:
        report["verified_uploads"] = uploads
    return report


def qualify(out, revision):
    """Apply the fixed superiority criterion only after verifying the entire archive."""
    report = _audit(out, revision, qualification=True)
    required = {f"v{version}-{path}-{cc}" for version in (1, 2)
                for path, controllers in APPLICABLE.items() for cc in controllers}
    scenarios = report["scenarios"]
    if (report["verified_uploads"] != 488 or report["verified_interop_uploads"] != 8 or len(scenarios) != 24
            or len(required) != 14 or not required.issubset(scenarios)):
        raise ValueError("unexpected qualification matrix")
    failed = []
    for label, score in scenarios.items():
        score.update(applicable=label in required, beats_quic_go=score["lower95"] > 1.0)
        if score["applicable"] and not score["beats_quic_go"]:
            failed.append(label)
    report.update(passes_qualification=not failed, failed_applicable_scenarios=failed)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    commands = p.add_subparsers(dest="command", required=True)
    paired.add_options(commands.add_parser("run"), delay_ms=25, loss=.01)
    for command in ("audit", "qualify"):
        verify = commands.add_parser(command)
        verify.add_argument("out", type=Path)
        verify.add_argument("--revision", required=True, help="expected full Git commit")
    args = p.parse_args()
    if args.command == "run":
        args, revision = paired.prepare(p, args)
        if args.delay_ms == 0 or args.loss == 0:
            p.error("both delay and loss are required for the impaired path")
        plan = list(cases(args.delay_ms, args.loss))
        args.out.mkdir(parents=True)
        meta = dict(vars(args), revision=revision)
        (args.out / "environment.json").write_text(json.dumps(meta, default=str, indent=2))
        endpoints = None
        for label, interop, settings in plan:
            print(label, flush=True)
            case = argparse.Namespace(**dict(vars(args), **settings, out=args.out / label))
            rows = paired.run(case, revision, interop=interop, endpoints=endpoints)
            if endpoints is None:
                endpoints = rows[0]["Client"], rows[0]["Server"]
        if args.smoke:
            print("Smoke only. No performance verdict.")
            return
    else:
        revision = args.revision
    summary = qualify(args.out, revision) if args.command == "qualify" else audit(args.out, revision)
    encoded = json.dumps(summary, allow_nan=False, indent=2)
    if args.command == "run":
        (args.out / "summary.json").write_text(encoded)
    print(encoded)
    if args.command == "qualify":
        if not summary["passes_qualification"]:
            raise SystemExit("at least one applicable paired upload lower bound is at or below 1.0")
    elif not summary["passes_upload_matrix"]:
        raise SystemExit("at least one paired upload lower bound is below 0.95")


if __name__ == "__main__":
    main()
