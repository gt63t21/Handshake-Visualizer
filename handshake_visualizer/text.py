"""Terminal ladder diagrams. Plain ASCII, so any console can show them."""

from __future__ import annotations

from .analyzer import Connection, Gap, Kind, fold, format_time, summary

WIDTH = 46
COLORS = {
    Kind.HANDSHAKE: "32",
    Kind.RETRANSMISSION: "33",
    Kind.OUT_OF_ORDER: "33",
    Kind.RESET: "31",
    Kind.FIN: "36",
}
MARKS = {Kind.RETRANSMISSION: "RETRANSMISSION", Kind.OUT_OF_ORDER: "OUT OF ORDER", Kind.RESET: "RESET"}


def _arrow(label: str, to_right: bool, broken: bool) -> str:
    body = f" {label} ".center(WIDTH - 1, "." if broken else "-")
    return f"{body}>" if to_right else f"<{body}"


def render(connection: Connection, show_all: bool = False, color: bool = False) -> str:
    lines = [
        f"#{connection.number}  {connection.client.endpoint} -> {connection.server.endpoint}",
        f"    {summary(connection)}",
        "",
        f"{'':12}{'client':<{WIDTH - 2}}server",
    ]
    start = connection.events[0].segment.time
    for row in fold(connection.events, show_all):
        if isinstance(row, Gap):
            text = f"({row.count} ordinary segments, {row.payload} bytes)"
            lines.append(f"{'':12} |{text:^{WIDTH}}|")
            continue
        when = format_time(row.segment.time - start)
        arrow = _arrow(row.label, row.from_client, row.kind is Kind.RETRANSMISSION)
        remark = ": ".join(part for part in (MARKS.get(row.kind, ""), row.note) if part)
        if color and row.kind in COLORS:
            arrow = f"\x1b[{COLORS[row.kind]}m{arrow}\x1b[0m"
        lines.append(f"{when:>12} |{arrow}| {remark}".rstrip())
    return "\n".join(lines) + "\n"
