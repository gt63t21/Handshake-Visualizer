"""Build samples/demo.pcap: invented traffic between documentation addresses.

Nothing is sent. The addresses are reserved for examples (RFC 5737, RFC 3849).
"""

from pathlib import Path

from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw
from scapy.utils import wrpcap

CLIENT, SERVER = "192.0.2.10", "198.51.100.20"
START = 1_767_225_600  # 2026-01-01 00:00 UTC
packets = []


class Flow:
    def __init__(self, begin, sport, dport, client=CLIENT, server=SERVER):
        self.begin, self.ports = begin, (sport, dport)
        self.hosts = (client, server)
        self.isn = (sport * 1000, dport * 7000 + 5)

    def send(self, at, who, flags, seq, ack=0, data=b""):
        """`seq` and `ack` are relative; `who` is 'c' or 's'."""
        me, you = (0, 1) if who == "c" else (1, 0)
        ip = IPv6 if ":" in self.hosts[0] else IP
        packet = (
            Ether(src=f"02:00:00:00:00:0{me + 1}", dst=f"02:00:00:00:00:0{you + 1}")
            / ip(src=self.hosts[me], dst=self.hosts[you])
            / TCP(
                sport=self.ports[me],
                dport=self.ports[you],
                flags=flags,
                seq=self.isn[me] + seq,
                ack=self.isn[you] + ack if "A" in flags else 0,
            )
        )
        if data:
            packet /= Raw(data)
        packet.time = START + self.begin + at
        packets.append(packet)

    def handshake(self):
        self.send(0, "c", "S", 0)
        self.send(0.024, "s", "SA", 0, 1)
        self.send(0.0243, "c", "A", 1, 1)


# 1. Opens, exchanges data, closes.
f = Flow(0, 51000, 80)
f.handshake()
f.send(0.025, "c", "PA", 1, 1, b"x" * 120)
f.send(0.050, "s", "A", 1, 121)
f.send(0.060, "s", "PA", 1, 121, b"x" * 900)
f.send(0.061, "c", "A", 121, 901)
f.send(0.070, "c", "FA", 121, 901)
f.send(0.095, "s", "FA", 901, 122)
f.send(0.0953, "c", "A", 122, 902)

# 2. Nothing listens on the port.
f = Flow(1, 51001, 8081)
f.send(0, "c", "S", 0)
f.isn = (f.isn[0], 0)
f.send(0.023, "s", "RA", 0, 1)

# 3. A firewall drops the SYN, so the client tries again, doubling the wait.
f = Flow(2, 51002, 3389)
for at in (0, 1.0, 3.0):
    f.send(at, "c", "S", 0)

# 4. A data segment is lost and sent again.
f = Flow(6, 51003, 443)
f.handshake()
f.send(0.030, "c", "PA", 1, 1, b"x" * 200)
f.send(0.260, "c", "PA", 1, 1, b"x" * 200)
f.send(0.285, "s", "A", 1, 201)
f.send(0.290, "s", "PA", 1, 201, b"x" * 400)
f.send(0.291, "c", "FA", 201, 401)
f.send(0.316, "s", "FA", 401, 202)
f.send(0.317, "c", "A", 202, 402)

# 5. The server drops the connection halfway through.
f = Flow(8, 51004, 22)
f.handshake()
f.send(0.030, "c", "PA", 1, 1, b"x" * 40)
f.send(0.055, "s", "RA", 1, 41)

# 6. IPv6. The client never sends the final ACK, so the server repeats its SYN-ACK.
f = Flow(9, 51005, 443, "2001:db8::10", "2001:db8::20")
f.send(0, "c", "S", 0)
f.send(0.020, "s", "SA", 0, 1)
f.send(1.020, "s", "SA", 0, 1)

target = Path(__file__).resolve().parent.parent / "samples" / "demo.pcap"
wrpcap(str(target), sorted(packets, key=lambda p: p.time))
print(f"Wrote {len(packets)} packets to {target}")
