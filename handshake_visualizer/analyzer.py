"""Group segments into connections and label what each segment did.

Terms and rules follow RFC 9293 (TCP). Sections are cited where they apply.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import Enum

from .reader import ACK, FIN, RST, SYN, Endpoint, Segment

SEQ_SPACE = 2**32
HALF_SPACE = 2**31


class Kind(str, Enum):
    HANDSHAKE = "handshake"
    DATA = "data"
    ACK = "ack"
    KEEPALIVE = "keep-alive"
    RETRANSMISSION = "retransmission"
    OUT_OF_ORDER = "out-of-order"
    FIN = "fin"
    RESET = "reset"


class Handshake(str, Enum):
    COMPLETE = "complete"
    REFUSED = "refused"  # SYN answered by RST
    UNANSWERED = "unanswered"  # SYN, then silence
    HALF_OPEN = "half-open"  # SYN and SYN-ACK, but no final ACK
    ABORTED = "aborted"  # SYN and SYN-ACK, then RST
    NOT_CAPTURED = "not captured"  # the capture misses part of the opening


FAILED_HANDSHAKES = {
    Handshake.REFUSED,
    Handshake.UNANSWERED,
    Handshake.HALF_OPEN,
    Handshake.ABORTED,
}


class Ending(str, Enum):
    CLOSED = "closed"  # FIN from both sides
    RESET = "reset"
    OPEN = "still open"  # the capture stops before the connection does


@dataclass
class Event:
    segment: Segment
    from_client: bool
    kind: Kind
    label: str
    note: str = ""


class Side:
    """What we know about one direction of a connection."""

    def __init__(self, endpoint: Endpoint):
        self.endpoint = endpoint
        self.isn: int | None = None
        self.isn_acked = False
        self.fin_seen = False
        self.sent_any = False  # sent something other than RST
        self.payload_bytes = 0
        self.highest_ack: int | None = None  # peer's data acknowledged, relative
        self._base: int | None = None  # sequence number that we display as 0
        self._next = 0  # highest relative sequence number seen
        self._seen: list[tuple[int, int]] = []  # merged, sorted [start, end)
        self._origin: dict[int, Segment] = {}  # start -> last segment sent there

    @property
    def next(self) -> int:
        return self._next

    def start_at(self, seq: int) -> None:
        if self._base is None:
            self._base = seq

    def relative(self, seq: int) -> int | None:
        """Undo 32-bit wraparound (RFC 9293 section 3.4)."""
        if self._base is None:
            return None
        distance = (seq - self._base - self._next + HALF_SPACE) % SEQ_SPACE - HALF_SPACE
        return self._next + distance

    def record(self, start: int, end: int, segment: Segment) -> tuple[bool, Segment | None]:
        """Mark [start, end) as sent. Returns (was any of it sent before, by whom)."""
        overlaps = False
        low, high = start, end
        kept = []
        for a, b in self._seen:
            if b < start or a > end:
                kept.append((a, b))
                continue
            if a < end and b > start:
                overlaps = True
            low, high = min(low, a), max(high, b)
        kept.append((low, high))
        kept.sort()
        self._seen = kept
        self.advance(end)
        original = self._origin.get(start) if overlaps else None
        self._origin[start] = segment
        return overlaps, original

    def advance(self, position: int) -> None:
        self._next = max(self._next, position)


@dataclass
class Connection:
    number: int
    client: Side
    server: Side
    events: list[Event] = field(default_factory=list)
    simultaneous_open: bool = False
    reset_by_client: bool | None = None
    first_syn: float | None = None
    syn_ack: float | None = None
    established: float | None = None
    handshake_retransmitted: bool = False

    def side_of(self, endpoint: Endpoint) -> Side:
        return self.client if endpoint == self.client.endpoint else self.server

    def count(self, kind: Kind) -> int:
        return sum(event.kind is kind for event in self.events)

    @property
    def was_reset(self) -> bool:
        return self.reset_by_client is not None

    @property
    def handshake(self) -> Handshake:
        client, server = self.client, self.server
        if client.isn is None:
            return Handshake.NOT_CAPTURED
        if server.isn is None:
            if server.sent_any:
                return Handshake.NOT_CAPTURED
            return Handshake.REFUSED if self.reset_by_client is False else Handshake.UNANSWERED
        if client.isn_acked and server.isn_acked:
            return Handshake.COMPLETE
        return Handshake.ABORTED if self.was_reset else Handshake.HALF_OPEN

    @property
    def ending(self) -> Ending | None:
        """How the connection ended, or None if it never opened."""
        if self.handshake in FAILED_HANDSHAKES:
            return None
        if self.client.fin_seen and self.server.fin_seen:
            return Ending.CLOSED
        return Ending.RESET if self.was_reset else Ending.OPEN

    @property
    def setup_time(self) -> float | None:
        """Seconds from the first SYN to the end of the handshake."""
        if self.first_syn is None or self.established is None:
            return None
        return self.established - self.first_syn

    @property
    def syn_rtt(self) -> float | None:
        """SYN to SYN-ACK. Unknown if either was resent: we can't tell which was answered."""
        if self.handshake_retransmitted or self.first_syn is None or self.syn_ack is None:
            return None
        return self.syn_ack - self.first_syn


def _flag_names(segment: Segment) -> str:
    names = [name for bit, name in ((SYN, "SYN"), (FIN, "FIN"), (RST, "RST")) if segment.has(bit)]
    if segment.has(ACK) and (names or not segment.length):
        names.append("ACK")
    if segment.length:
        names.append("DATA")
    return "-".join(names) or "(no flags)"


def _acknowledges(ack: int, isn: int) -> bool:
    return (ack - isn - 1) % SEQ_SPACE < HALF_SPACE


def _starts_new_connection(current: Connection, segment: Segment) -> bool:
    """Ports get reused, so a SYN may open a new connection on a known pair."""
    if not segment.has(SYN) or segment.has(RST):
        return False
    sender = current.side_of(segment.src)
    if sender.isn is not None:
        return sender.isn != segment.seq  # same number: a resent SYN
    if segment.has(ACK):
        # The normal answer to a SYN, unless the connection was already under way.
        return sender.sent_any or current.client.isn is None
    # Both sides may send a SYN at once (RFC 9293 section 3.5, figure 7).
    simultaneous = (
        current.client.isn is not None and not sender.sent_any and not current.was_reset
    )
    return not simultaneous


def _open_connection(number: int, segment: Segment) -> Connection:
    client, server = segment.src, segment.dst
    if segment.has(SYN):
        if segment.has(ACK):
            client, server = server, client
    elif client.port < server.port:
        client, server = server, client  # guess: servers use the lower port
    return Connection(number, Side(client), Side(server))


def _reset_note(connection: Connection, by_client: bool) -> str:
    who = "client" if by_client else "server"
    if connection.client.fin_seen and connection.server.fin_seen:
        return "sent after both sides had closed"
    before = connection.handshake
    if before is Handshake.UNANSWERED:
        return "client gave up" if by_client else "connection refused"
    if before is Handshake.HALF_OPEN:
        return f"{who} aborted the handshake"
    return f"{who} aborted the connection"


def _add(connection: Connection, segment: Segment) -> None:
    by_client = segment.src == connection.client.endpoint
    sender = connection.client if by_client else connection.server
    peer = connection.server if by_client else connection.client

    if segment.has(RST):
        relative = sender.relative(segment.seq)
        position = segment.seq if relative is None else relative
        note = _reset_note(connection, by_client)
        if connection.reset_by_client is None:
            connection.reset_by_client = by_client
        connection.events.append(
            Event(segment, by_client, Kind.RESET, f"{_flag_names(segment)} seq={position}", note)
        )
        return

    syn, fin = segment.has(SYN), segment.has(FIN)
    if syn and not segment.has(ACK) and not by_client and connection.client.isn is not None:
        connection.simultaneous_open = True
    if syn:
        sender.isn = segment.seq
    sender.start_at(segment.seq)
    sender.sent_any = True
    start = sender.relative(segment.seq)
    end = start + segment.length + syn + fin  # SYN and FIN each use one number

    kind, note = Kind.ACK, ""
    if end > start:
        previous_next = sender.next
        acked = sender.highest_ack is not None and sender.highest_ack >= end
        resent, original = sender.record(start, end, segment)
        if resent:
            if segment.length == 1 and not (syn or fin) and start == previous_next - 1 and acked:
                kind = Kind.KEEPALIVE
            else:
                kind = Kind.RETRANSMISSION
                if original:
                    delay = segment.time - original.time
                    note = f"resends packet {original.number} after {format_time(delay)}"
                else:
                    note = "resends bytes already sent"
        elif start < previous_next:
            kind, note = Kind.OUT_OF_ORDER, "fills an earlier gap"
        elif syn:
            kind = Kind.HANDSHAKE
        elif fin:
            kind = Kind.FIN
        else:
            kind = Kind.DATA
        if kind is not Kind.KEEPALIVE and not resent:
            sender.payload_bytes += segment.length
    elif start == sender.next - 1 and sender.highest_ack == sender.next:
        kind = Kind.KEEPALIVE
    else:
        sender.advance(start)

    if fin:
        sender.fin_seen = True
    if syn:
        connection.handshake_retransmitted |= kind is Kind.RETRANSMISSION
        if segment.has(ACK):
            if connection.syn_ack is None:
                connection.syn_ack = segment.time
        elif connection.first_syn is None:
            connection.first_syn = segment.time

    label = f"{_flag_names(segment)} seq={start}"
    if segment.has(ACK):
        relative_ack = peer.relative(segment.ack)
        label += f" ack={segment.ack if relative_ack is None else relative_ack}"
        if relative_ack is not None:
            peer.highest_ack = max(relative_ack, peer.highest_ack or 0)
        if peer.isn is not None and not peer.isn_acked and _acknowledges(segment.ack, peer.isn):
            peer.isn_acked = True
            if sender.isn_acked and sender.isn is not None:
                connection.established = segment.time
                if kind in (Kind.ACK, Kind.DATA):
                    kind = Kind.HANDSHAKE
                note = note or "connection established"
    if segment.length:
        label += f" len={segment.length}"
    connection.events.append(Event(segment, by_client, kind, label, note))


def analyze(segments: Iterable[Segment]) -> list[Connection]:
    connections: list[Connection] = []
    current: dict[frozenset[Endpoint], Connection] = {}
    for segment in segments:
        key = frozenset((segment.src, segment.dst))
        connection = current.get(key)
        if connection is None or _starts_new_connection(connection, segment):
            connection = _open_connection(len(connections) + 1, segment)
            connections.append(connection)
            current[key] = connection
        _add(connection, segment)
    return connections


def format_time(seconds: float) -> str:
    if abs(seconds) >= 1:
        return f"{seconds:.2f} s"
    return f"{seconds * 1000:.2f} ms"


@dataclass
class Gap:
    """A run of ordinary segments folded into one row."""

    count: int
    payload: int


ORDINARY = {Kind.DATA, Kind.ACK, Kind.KEEPALIVE}


def fold(events: list[Event], show_all: bool = False) -> list[Event | Gap]:
    """Replace runs of three or more ordinary segments with a single Gap."""
    rows: list[Event | Gap] = []
    run: list[Event] = []

    def flush() -> None:
        if len(run) < 3:
            rows.extend(run)
        else:
            rows.append(Gap(len(run), sum(event.segment.length for event in run)))
        run.clear()

    for event in events:
        if event.kind in ORDINARY and not show_all:
            run.append(event)
        else:
            flush()
            rows.append(event)
    flush()
    return rows


def summary(connection: Connection) -> str:
    """One line in plain words, shared by both renderers."""
    parts = [f"handshake {connection.handshake.value}"]
    if connection.setup_time is not None:
        parts[0] += f" in {format_time(connection.setup_time)}"
    if connection.simultaneous_open:
        parts.append("simultaneous open")
    if connection.ending is Ending.RESET:
        parts.append(f"reset by {'client' if connection.reset_by_client else 'server'}")
    elif connection.ending:
        parts.append(connection.ending.value)
    resent = connection.count(Kind.RETRANSMISSION)
    if resent:
        parts.append(f"{resent} retransmission{'s' if resent != 1 else ''}")
    return ", ".join(parts)
