"""Read a capture file and reduce each TCP packet to the fields we need.

This is the only module that touches Scapy, so the analysis can be tested
without building real packets.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path

# Scapy warns about missing interfaces/libpcap on import. We never sniff.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

from scapy.error import Scapy_Exception  # noqa: E402
from scapy.layers.inet import IP, TCP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


class CaptureError(Exception):
    """The file could not be read as a packet capture."""


@dataclass(frozen=True, order=True)
class Endpoint:
    ip: str
    port: int

    def __str__(self) -> str:
        return f"[{self.ip}]:{self.port}" if ":" in self.ip else f"{self.ip}:{self.port}"


@dataclass(frozen=True)
class Segment:
    """One TCP segment. `number` matches Wireshark's packet number."""

    number: int
    time: float  # seconds since the first packet in the file
    src: Endpoint
    dst: Endpoint
    seq: int
    ack: int
    flags: int
    length: int  # payload bytes

    def has(self, flag: int) -> bool:
        return bool(self.flags & flag)


@dataclass
class Capture:
    segments: list[Segment]
    total_packets: int


def _payload_length(ip, tcp) -> int:
    """Payload size according to the headers, not the captured bytes.

    Captures made with a snap length cut packets short, and small Ethernet
    frames carry padding, so counting captured bytes gives wrong answers.
    """
    tcp_header = (tcp.dataofs or 5) * 4
    if isinstance(ip, IP):
        # A length of 0 means the network card was going to fill it in (TSO).
        ip_payload = ip.len - (ip.ihl or 5) * 4 if ip.len else None
    else:
        extensions = 0
        layer = ip.payload
        while layer is not tcp:
            extensions += len(layer.original) - len(layer.payload.original)
            layer = layer.payload
        ip_payload = ip.plen - extensions if ip.plen else None
    if ip_payload is None:
        return len(tcp.payload)
    return max(0, ip_payload - tcp_header)


def _to_segment(packet, number: int, start) -> Segment | None:
    tcp = packet.getlayer(TCP)
    if tcp is None:
        return None
    # The nearest IP header above TCP, so tunnelled traffic uses the inner one.
    ip = tcp.underlayer
    while ip is not None and not isinstance(ip, (IP, IPv6)):
        ip = ip.underlayer
    if ip is None:
        return None
    return Segment(
        number=number,
        time=float(packet.time - start),
        src=Endpoint(ip.src, tcp.sport),
        dst=Endpoint(ip.dst, tcp.dport),
        seq=tcp.seq,
        ack=tcp.ack,
        flags=int(tcp.flags),
        length=_payload_length(ip, tcp),
    )


def read_capture(path: str | Path) -> Capture:
    """Read a .pcap or .pcapng file (optionally gzipped)."""
    segments: list[Segment] = []
    total = 0
    start = None
    try:
        with PcapReader(str(path)) as reader:
            for packet in reader:
                total += 1
                if start is None:
                    start = packet.time
                segment = _to_segment(packet, total, start)
                if segment is not None:
                    segments.append(segment)
    except OSError as error:
        raise CaptureError(f"cannot open {path}: {error.strerror or error}") from error
    except (Scapy_Exception, EOFError) as error:
        raise CaptureError(f"{path} is not a readable pcap or pcapng file") from error
    return Capture(segments, total)
