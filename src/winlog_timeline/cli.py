"""Command line interface for winlog-timeline."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from winlog_timeline import __version__
from winlog_timeline.timeline import InputError, Options, analyze_files


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="winlog-timeline",
        description="Build a Windows event timeline from CSV/JSON exports and flag sequences.",
    )
    parser.add_argument("paths", nargs="+", type=Path, help="CSV or JSON event export files")
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=15,
        help="Correlation window in minutes (default: %(default)s)",
    )
    parser.add_argument(
        "--fail-threshold",
        type=int,
        default=5,
        help="Failed logons for failed_logon_burst (default: %(default)s)",
    )
    parser.add_argument(
        "--brute-threshold",
        type=int,
        default=3,
        help="Failed logons before a success for bruteforce_then_success (default: %(default)s)",
    )
    parser.add_argument(
        "--spray-threshold",
        type=int,
        default=4,
        help="Distinct users failed from one IP for password_spray (default: %(default)s)",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    options = Options(
        window_minutes=args.window_minutes,
        fail_threshold=args.fail_threshold,
        brute_threshold=args.brute_threshold,
        spray_threshold=args.spray_threshold,
    )
    try:
        report = analyze_files(list(args.paths), options)
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return 0
