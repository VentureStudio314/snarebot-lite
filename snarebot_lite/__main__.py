"""Command-line entry point for SNAREbot Lite."""

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .scan import from_baseline, scan_paths


def display_path(path):
    # Escape filename control characters before writing to a terminal.
    return json.dumps(path, ensure_ascii=True)[1:-1]


class UsageParser(argparse.ArgumentParser):
    def error(self, message):
        self.print_usage(sys.stderr)
        self.exit(64, f"{self.prog}: error: {message}\n")


def main(argv=None):
    parser = UsageParser(
        prog="snarebot-lite", description="Check agent skill folders and MCP configs locally."
    )
    parser.add_argument("paths", metavar="PATH", type=Path, nargs="+")
    parser.add_argument("--baseline", type=Path, metavar="PREVIOUS.JSON", help="compare MCP definition fingerprints")
    parser.add_argument("--json", action="store_true", help="write a machine-readable report")
    parser.add_argument("--version", action="version", version=f"SNAREbot Lite {__version__}")
    args = parser.parse_args(argv)
    try:
        baseline = from_baseline(args.baseline) if args.baseline else None
    except (OSError, ValueError, RecursionError):
        parser.error("--baseline requires a readable SNAREbot Lite JSON report")
    report = scan_paths(args.paths, baseline)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for file in report["files"]:
            print(f'{file["label"]}  {display_path(file["path"])}')
            for finding in file["findings"]:
                where = f'line {finding["line"]}  ' if "line" in finding else ""
                print(f'  {where}{finding["label"]}  {finding["explanation"]}')
        print("Summary  " + "  |  ".join(f"{count} {label}" for label, count in report["summary"].items()))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
