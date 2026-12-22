from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from pathlib import Path

from . import __version__, html, text
from .analyzer import FAILED_HANDSHAKES, Connection, Kind, analyze
from .reader import CaptureError, read_capture

FILTERS = {
    "failed": lambda c: c.handshake in FAILED_HANDSHAKES,
    "resets": lambda c: c.was_reset,
    "retransmissions": lambda c: c.count(Kind.RETRANSMISSION) > 0,
}


def _positive(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return number


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="handshake-viz",
        description="Draw TCP handshakes, resets, and retransmissions from a capture file. "
        "Reads files only: it never sniffs or sends traffic.",
    )
    parser.add_argument("pcap", type=Path, help="a .pcap or .pcapng file you captured yourself")
    parser.add_argument("--html", type=Path, metavar="FILE", help="write an HTML report")
    parser.add_argument(
        "--open", action="store_true", help="open the HTML report (default file: report.html)"
    )
    parser.add_argument("--only", choices=FILTERS, help="show only these connections")
    parser.add_argument("--all-segments", action="store_true", help="do not fold ordinary traffic")
    parser.add_argument(
        "--limit", type=_positive, default=100, metavar="N", help="connections to draw (default 100)"
    )
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        capture = read_capture(args.pcap)
    except CaptureError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2

    connections: list[Connection] = analyze(capture.segments)
    found = len(connections)
    if args.only:
        connections = [c for c in connections if FILTERS[args.only](c)]
    omitted = max(0, len(connections) - args.limit)
    connections = connections[: args.limit]

    output = args.html or (Path("report.html") if args.open else None)
    if output:
        try:
            output.write_text(
                html.render(connections, args.pcap.name, omitted, args.all_segments),
                encoding="utf-8",
            )
        except OSError as error:
            print(f"error: cannot write {output}: {error.strerror}", file=sys.stderr)
            return 2
    else:
        color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
        for connection in connections:
            print(text.render(connection, args.all_segments, color))

    print(
        f"{capture.total_packets} packets, {len(capture.segments)} TCP segments, "
        f"{found} connections, {len(connections)} drawn"
    )
    if omitted:
        print(f"{omitted} left out. Raise --limit to include them.")
    if output:
        print(f"Report: {output}")
        if args.open:
            webbrowser.open(output.resolve().as_uri())
    return 0
