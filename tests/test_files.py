"""End to end: real capture files in, output out."""

from pathlib import Path

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6, IPv6ExtHdrDestOpt
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

from handshake_visualizer.analyzer import Ending, Handshake, Kind, analyze
from handshake_visualizer.cli import main
from handshake_visualizer.reader import CaptureError, read_capture

DEMO = Path(__file__).parent.parent / "samples" / "demo.pcap"


def test_demo_capture():
    connections = analyze(read_capture(DEMO).segments)
    assert [(c.handshake, c.ending, c.count(Kind.RETRANSMISSION)) for c in connections] == [
        (Handshake.COMPLETE, Ending.CLOSED, 0),
        (Handshake.REFUSED, None, 0),
        (Handshake.UNANSWERED, None, 2),
        (Handshake.COMPLETE, Ending.CLOSED, 1),
        (Handshake.COMPLETE, Ending.RESET, 0),
        (Handshake.HALF_OPEN, None, 1),
    ]


# Fixed addresses: without them Scapy looks up a network interface, which fails
# on Windows machines that have no capture driver.
ETHER = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
IPV4 = IP(src="192.0.2.10", dst="198.51.100.20")
IPV6 = IPv6(src="2001:db8::10", dst="2001:db8::20")


def _lengths(tmp_path, *packets, cut=None):
    path = tmp_path / "t.pcap"
    raw = [Ether(bytes(p)) for p in packets]
    if cut:
        raw = [Ether(bytes(p)[:cut]) for p in raw]
    wrpcap(str(path), raw)
    return [s.length for s in read_capture(path).segments]


def test_payload_length_comes_from_headers(tmp_path):
    tcp = TCP(sport=1, dport=2, flags="A")
    padded = Ether(bytes(ETHER / IPV4 / tcp) + b"\0" * 6)
    long = ETHER / IPV4 / tcp / Raw(b"x" * 500)
    assert _lengths(tmp_path, padded) == [0]
    assert _lengths(tmp_path, long, cut=60) == [500]
    assert _lengths(tmp_path, ETHER / IPV6 / IPv6ExtHdrDestOpt() / tcp / Raw(b"abc")) == [3]


def test_other_protocols_are_ignored(tmp_path):
    quoted = ETHER / IPV4 / ICMP(type=3, code=1) / IPV4 / TCP()
    assert _lengths(tmp_path, quoted, ETHER / IPV4 / UDP()) == []


@pytest.mark.parametrize("content", [b"", b"not a capture", b"\xd4\xc3\xb2\xa1"])
def test_bad_files_give_a_clear_error(tmp_path, content, capsys):
    path = tmp_path / "bad.pcap"
    path.write_bytes(content)
    with pytest.raises(CaptureError):
        read_capture(path)
    assert main([str(path)]) == 2
    assert "not a readable pcap" in capsys.readouterr().err


def test_missing_file(capsys):
    assert main(["nope.pcap"]) == 2
    assert "cannot open" in capsys.readouterr().err


def test_text_output(capsys):
    assert main([str(DEMO), "--only", "resets"]) == 0
    out = capsys.readouterr().out
    assert "connection refused" in out
    assert "6 connections, 2 drawn" in out
    out.encode("ascii")  # safe on any console


def test_html_output_escapes_file_name(tmp_path, capsys):
    # "<" is not allowed in Windows file names, "&" is.
    source = tmp_path / "a&b.pcap"
    source.write_bytes(DEMO.read_bytes())
    target = tmp_path / "out.html"
    assert main([str(source), "--html", str(target), "--limit", "2"]) == 0
    page = target.read_text(encoding="utf-8")
    assert "a&amp;b.pcap" in page and "a&b.pcap" not in page
    assert page.count("<details") == 2
    assert "4 more connections were left out" in page
