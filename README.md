# Handshake visualizer

[![CI](https://github.com/gt63t21/Handshake-Visualizer/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/gt63t21/Handshake-Visualizer/actions/workflows/ci.yml)

Draws the TCP handshakes, resets, and retransmissions in a packet capture, one diagram per connection.

![The tool running on the demo capture](docs/demo.gif)

## Run it

You need Python 3.10 or newer. From this folder:

```bash
python -m pip install -e .
```

```bash
python -m handshake_visualizer samples/demo.pcap --open
```

The second command writes `report.html` and opens it. Leave out `--open` to draw in the terminal instead. On macOS and Linux the command may be `python3`.

In VS Code, press F5 to run the same demo.

## Use your own capture

Capture only on machines and networks you own or have permission to monitor. In Wireshark, record some traffic and choose File > Save As. With tcpdump on Linux or macOS:

```bash
sudo tcpdump -i any -s 128 -w mine.pcap tcp
```

```bash
python -m handshake_visualizer mine.pcap --open
```

| Option | Effect |
| --- | --- |
| `--html FILE` | Write the report to a file of your choice |
| `--only failed` | Show only failed handshakes. Also `resets` and `retransmissions` |
| `--all-segments` | Draw every segment instead of folding ordinary traffic |
| `--limit N` | Draw up to N connections (default 100) |

Captures and reports contain real addresses. `.gitignore` keeps captures and `report.html` out of git, but check before you commit.

## What the results mean

| Handshake | What was seen |
| --- | --- |
| complete | SYN, SYN-ACK, ACK |
| refused | The SYN was answered with a reset. Usually nothing listens on that port |
| unanswered | No reply to the SYN. Often a firewall, or a host that is down |
| half-open | SYN and SYN-ACK, but no final ACK |
| aborted | SYN and SYN-ACK, then a reset |
| not captured | The capture misses part of the opening |

## How it works

```
capture file -> reader.py -> analyzer.py -> text.py or html.py
                (Scapy)      (RFC 9293)
```

- `reader.py` reduces each packet to addresses, sequence numbers, flags, and payload length.
- `analyzer.py` groups segments into connections and tracks which bytes each side has sent. Bytes sent twice are a retransmission. Bytes that arrive late but were never seen before are out of order.
- `text.py` and `html.py` draw the result. The HTML report is one file and loads nothing from the internet.

## What it does not do

- It does not capture or send traffic. It only reads files.
- It does not detect attacks. A half-open handshake can be a scan, packet loss, or a capture that stopped early.
- It sees only what the capture saw. If a packet was lost before the capture point, its replacement shows as out of order, not as a retransmission.
- It reports each packet the file contains. Some setups record packets twice (`tcpdump -i any` can), and the copies show as retransmissions.
- It does not reassemble IP fragments or decode application data.
- It loads the whole capture into memory. Filter very large files first.

## Tests

```bash
python -m pip install -e ".[dev]"
```

```bash
python -m pytest
```

GitHub Actions runs the tests on Windows and Linux for every push. The tool has not been tested on macOS.

`samples/demo.pcap` is invented traffic between reserved example addresses, built by `scripts/make_sample.py`.

## How I built it

An AI assistant (Claude Code) wrote the code, tests, sample capture, and this README from a one-line project brief.

The assistant also compared the labels with Wireshark's (`tshark`) on 863 packets of real Linux loopback traffic, with 6% of packets dropped on purpose. Connection grouping, payload lengths, 45 retransmissions, and 5 resets all matched. That is one test on one system, not proof for every capture.

<!-- TODO before publishing: say in your own words what YOU verified and changed. -->

## Roadmap

- Option to hide real addresses in reports
- Tell fast retransmissions from timeouts
- Mark duplicate ACKs and zero windows

## License

MIT
