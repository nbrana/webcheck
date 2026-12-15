"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from .capture import capture_all
from .compare import classify, classify_all
from .iis import iis_signals
from .inputs import InputError, parse_hostnames, parse_hosts
from .models import Pair, read_results, write_results, write_results_csv
from .report import build_report
from .shots import build_shots_report, read_shots, shoot_all, write_shots

_MARK = {
    "differs": "DIFFERS ",
    "exposed": "EXPOSED ",
    "cert-err": "cert-err",
    "unreachable": "down    ",
    "same": "same    ",
    "unknown": "?       ",
}


def summary_line(pairs: list[Pair]) -> str:
    flagged = sum(1 for p in pairs if p.verdict == "differs")
    exposed = sum(1 for p in pairs if p.verdict == "exposed")
    return f"{flagged} of {len(pairs)} pair(s) flagged as differing, {exposed} as exposed."


def _progress(pair: Pair) -> None:
    classify(pair)
    print(f"  {_MARK.get(pair.verdict, '?')}  {pair.hostname} ({pair.ip})", file=sys.stderr)


def _run_capture(args) -> int:
    try:
        targets = parse_hosts(args.hosts)
    except (InputError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    print(f"Capturing {len(targets)} host(s) -> {args.out}", file=sys.stderr)
    pairs = asyncio.run(
        capture_all(
            targets,
            args.out,
            concurrency=args.concurrency,
            timeout_ms=args.timeout * 1000,
            on_done=_progress,
        )
    )
    pairs = classify_all(pairs)
    write_results(pairs, args.out)

    if not args.no_report:
        report = build_report(pairs, args.out)
        print(f"\nReport: {report}", file=sys.stderr)

    print(summary_line(pairs), file=sys.stderr)
    return 0


def _run_report(args) -> int:
    try:
        pairs = read_results(args.out)
    except (OSError, KeyError, ValueError) as exc:
        print(f"error: cannot read {args.out}/results.json: {exc}", file=sys.stderr)
        return 2
    pairs = classify_all(pairs)
    write_results(pairs, args.out)
    report = build_report(pairs, args.out)
    print(f"Report: {report}", file=sys.stderr)
    if args.csv:
        csv_path = write_results_csv(pairs, args.out)
        print(f"CSV: {csv_path}", file=sys.stderr)
    return 0


def _shot_progress(host: str, cap) -> None:
    mark = "IIS     " if iis_signals(cap) else ("ok      " if cap.ok else "down    ")
    print(f"  {mark}  {host}", file=sys.stderr)


def _run_shots(args) -> int:
    if args.rebuild:
        try:
            results = read_shots(args.out)
        except (OSError, KeyError, ValueError) as exc:
            print(f"error: cannot read {args.out}/shots.json: {exc}", file=sys.stderr)
            return 2
    else:
        if args.hosts is None:
            print("error: hosts file required unless --rebuild", file=sys.stderr)
            return 2
        try:
            hosts = parse_hostnames(args.hosts)
        except (InputError, OSError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Screenshotting {len(hosts)} host(s) -> {args.out}", file=sys.stderr)
        results = asyncio.run(
            shoot_all(hosts, args.out, concurrency=args.concurrency,
                      timeout_ms=args.timeout * 1000, on_done=_shot_progress)
        )
    write_shots(results, args.out)
    report = build_shots_report(results, args.out)
    n_iis = sum(1 for _, c in results if iis_signals(c))
    print(f"\nReport: {report}\nIIS list: {args.out / 'iis.csv'}", file=sys.stderr)
    print(f"{n_iis} of {len(results)} host(s) look like IIS.", file=sys.stderr)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="webcheck",
        description="Render each host by hostname and by IP, then compare the two.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    cap = sub.add_parser("capture", help="render every host and write results + report")
    cap.add_argument("hosts", type=Path, help="CSV file of hostname,ip rows")
    cap.add_argument("-o", "--out", type=Path, default=Path("out"), help="output directory")
    cap.add_argument("-c", "--concurrency", type=int, default=4, help="parallel hosts")
    cap.add_argument("-t", "--timeout", type=int, default=20, help="per-page timeout, seconds")
    cap.add_argument("--no-report", action="store_true", help="skip HTML generation")
    cap.set_defaults(func=_run_capture)

    rep = sub.add_parser("report", help="rebuild the HTML report from an existing results.json")
    rep.add_argument("-o", "--out", type=Path, default=Path("out"), help="output directory")
    rep.add_argument("--csv", action="store_true", help="also write results.csv")
    rep.set_defaults(func=_run_report)

    sh = sub.add_parser("shots", help="screenshot hostnames only (no IPs) and flag IIS servers")
    sh.add_argument("hosts", type=Path, nargs="?", help="file of hostnames, one per line")
    sh.add_argument("-o", "--out", type=Path, default=Path("out-shots"), help="output directory")
    sh.add_argument("-c", "--concurrency", type=int, default=4, help="parallel hosts")
    sh.add_argument("-t", "--timeout", type=int, default=20, help="per-page timeout, seconds")
    sh.add_argument("--rebuild", action="store_true", help="rebuild iis.csv + HTML from shots.json")
    sh.set_defaults(func=_run_shots)

    return parser


def main() -> None:
    args = build_parser().parse_args()
    raise SystemExit(args.func(args))
