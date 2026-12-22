"""A single-file HTML report. No network requests, no external assets."""

from __future__ import annotations

from html import escape

from .analyzer import (
    FAILED_HANDSHAKES,
    Connection,
    Ending,
    Event,
    Gap,
    Kind,
    fold,
    format_time,
    summary,
)

MAX_ROWS = 300  # per connection, so a noisy one cannot freeze the browser
ROW = 46
TOP = 44
LEFT, RIGHT = 120, 560

STYLE = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--ink:#17202b;--soft:#5a6675;--line:#d5dbe2;
--handshake:#137a3f;--retransmission:#a85800;--reset:#c22a2a;--fin:#2161b8;--plain:#697586}
@media(prefers-color-scheme:dark){:root{--bg:#10151b;--card:#19212a;--ink:#e6ebf0;--soft:#9ba8b6;--line:#33404d;
--handshake:#4cc47e;--retransmission:#f0a445;--reset:#ff7b74;--fin:#76acf5;--plain:#93a1b0}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif}
main{max-width:980px;margin:auto;padding:32px 16px 64px}
h1{font-size:1.6rem;margin:0}
p{margin:4px 0;color:var(--soft)}
.controls{display:flex;flex-wrap:wrap;gap:8px;margin:24px 0 16px}
button,input{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:6px 12px}
button{cursor:pointer}
button[aria-pressed=true]{background:var(--ink);color:var(--bg);border-color:var(--ink)}
input{flex:1 1 200px;min-width:0}
:focus-visible{outline:2px solid var(--fin);outline-offset:2px}
details{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:0 0 12px}
summary{padding:12px 16px;cursor:pointer;overflow-wrap:anywhere}
summary b{font-family:ui-monospace,Consolas,monospace;font-size:.95rem}
summary span{display:block;color:var(--soft);font-size:.92rem}
.bad summary span{color:var(--reset)}.warn summary span{color:var(--retransmission)}
.ladder{overflow-x:auto;padding:0 16px 16px}
svg{display:block;width:100%;min-width:820px;height:auto;font:13px ui-monospace,Consolas,monospace;fill:var(--ink)}
.life{stroke:var(--line);stroke-width:2}
.soft{fill:var(--soft)}
.arrow{stroke:currentColor;stroke-width:2;fill:none}
.head{fill:currentColor}
g text{fill:currentColor}
.handshake{color:var(--handshake)}.retransmission,.out-of-order{color:var(--retransmission)}
.retransmission .arrow{stroke-dasharray:7 5}
.reset{color:var(--reset)}.fin{color:var(--fin)}.data,.ack,.keep-alive{color:var(--plain)}
"""

SCRIPT = """
const cards=[...document.querySelectorAll('details')],buttons=[...document.querySelectorAll('button')];
const search=document.querySelector('input'),empty=document.getElementById('empty');let tag='all';
function apply(){const q=search.value.trim().toLowerCase();let shown=0;
for(const c of cards){const ok=(tag==='all'||c.dataset.tags.split(' ').includes(tag))&&c.dataset.name.includes(q);
c.hidden=!ok;shown+=ok}empty.hidden=shown>0}
for(const b of buttons)b.onclick=()=>{tag=b.dataset.tag;for(const o of buttons)o.setAttribute('aria-pressed',o===b);apply()};
search.oninput=apply;
"""


def _row(event: Event, y: int, start: float) -> str:
    x1, x2 = (LEFT, RIGHT) if event.from_client else (RIGHT, LEFT)
    direction = 1 if event.from_client else -1
    tip = x2 - 3 * direction
    y2 = y + 10
    if event.kind is Kind.RESET:  # a cross rather than an arrowhead
        end = (
            f'<path class="arrow" d="M{tip - 6} {y2 - 6}l12 12m0 -12l-12 12"/>'
        )
    else:
        back = tip - 10 * direction
        end = f'<path class="head" d="M{tip} {y2}L{back} {y2 - 5}L{back} {y2 + 5}Z"/>'
    name = {
        Kind.RETRANSMISSION: "Retransmission",
        Kind.OUT_OF_ORDER: "Out of order",
        Kind.RESET: "Reset",
        Kind.KEEPALIVE: "Keep-alive",
    }.get(event.kind)
    remark = ""
    if name or event.note:
        first, second = (name, event.note) if name else (event.note, "")
        remark = f'<text x="{RIGHT + 16}" y="{y + 4}">{escape(first)}</text>'
        if second:
            remark += f'<text x="{RIGHT + 16}" y="{y + 20}" class="note">{escape(second)}</text>'
    when = format_time(event.segment.time - start)
    return (
        f'<g class="{event.kind.value}"><title>Packet {event.segment.number}</title>'
        f'<text x="{LEFT - 12}" y="{y + 4}" text-anchor="end" style="fill:var(--soft)">{when}</text>'
        f'<path class="arrow" d="M{x1} {y}L{tip} {y2}"/>{end}'
        f'<text x="{(LEFT + RIGHT) // 2}" y="{y - 4}" text-anchor="middle">{escape(event.label)}</text>'
        f"{remark}</g>"
    )


def _ladder(connection: Connection, show_all: bool) -> str:
    rows = fold(connection.events, show_all)
    hidden = len(rows) - MAX_ROWS
    rows = rows[:MAX_ROWS]
    height = TOP + ROW * len(rows) + 16
    start = connection.events[0].segment.time
    parts = [
        f'<svg viewBox="0 0 900 {height}" role="img" '
        f'aria-label="{escape(f"Connection {connection.number}: {summary(connection)}")}">',
        f'<text x="{LEFT}" y="16" text-anchor="middle">client</text>',
        f'<text x="{RIGHT}" y="16" text-anchor="middle">server</text>',
        f'<path class="life" d="M{LEFT} 24V{height}M{RIGHT} 24V{height}"/>',
    ]
    for index, row in enumerate(rows):
        y = TOP + ROW * index + 10
        if isinstance(row, Gap):
            parts.append(
                f'<text class="soft" x="{(LEFT + RIGHT) // 2}" y="{y + 8}" text-anchor="middle">'
                f"{row.count} ordinary segments, {row.payload:,} bytes</text>"
            )
        else:
            parts.append(_row(row, y, start))
    parts.append("</svg>")
    if hidden > 0:
        parts.append(f"<p>{hidden:,} later rows are not drawn.</p>")
    return "".join(parts)


def _tags(connection: Connection) -> list[str]:
    tags = []
    if connection.handshake in FAILED_HANDSHAKES:
        tags.append("failed")
    if connection.was_reset:
        tags.append("resets")
    if connection.count(Kind.RETRANSMISSION):
        tags.append("retransmissions")
    return tags


def render(
    connections: list[Connection], source: str, omitted: int = 0, show_all: bool = False
) -> str:
    cards = []
    totals = {"failed": 0, "resets": 0, "retransmissions": 0}
    for connection in connections:
        tags = _tags(connection)
        for tag in tags:
            totals[tag] += 1
        name = f"{connection.client.endpoint} → {connection.server.endpoint}"
        bad = "failed" in tags or connection.ending is Ending.RESET
        tone = "bad" if bad else "warn" if "retransmissions" in tags else "good"
        cards.append(
            f'<details class="{tone}" data-tags="{" ".join(tags)}" data-name="{escape(name.lower())}"'
            f'{" open" if len(connections) <= 10 else ""}>'
            f"<summary><b>{connection.number}. {escape(name)}</b>"
            f"<span>{escape(summary(connection))}</span></summary>"
            f'<div class="ladder">{_ladder(connection, show_all)}</div></details>'
        )
    labels = {
        "failed": "Failed handshakes",
        "resets": "Resets",
        "retransmissions": "Retransmissions",
    }
    filters = f'<button data-tag="all" aria-pressed="true">All {len(connections)}</button>' + "".join(
        f'<button data-tag="{tag}" aria-pressed="false">{labels[tag]} {count}</button>'
        for tag, count in totals.items()
    )
    note = f"<p>{omitted:,} more connections were left out. Raise --limit to include them.</p>" if omitted else ""
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
        f"<title>TCP connections in {escape(source)}</title><style>{STYLE}</style></head><body><main>"
        f"<h1>TCP connections in {escape(source)}</h1>"
        "<p>Times count from each connection's first packet. Sequence numbers are relative.</p>"
        f'{note}<div class="controls">{filters}'
        '<input type="search" placeholder="Filter by address or port" aria-label="Filter by address or port">'
        f'</div>{"".join(cards)}<p id="empty" hidden>No connections match.</p>'
        f"</main><script>{SCRIPT}</script></body></html>"
    )
