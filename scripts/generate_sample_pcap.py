"""Generate synthetic sample_capture.pcap for offline demonstration without Npcap.

Author: Rajesh Jillella
"""

from __future__ import annotations

from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import codealpha_sniffer  # noqa: F401, E402

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import RawPcapWriter


def build_sample_packets() -> list:
    packets = [
        # 1. ARP Request
        Ether(src="00:11:22:33:44:55", dst="ff:ff:ff:ff:ff:ff")
        / ARP(op=1, hwsrc="00:11:22:33:44:55", psrc="192.168.1.50", hwdst="00:00:00:00:00:00", pdst="192.168.1.1"),
        # 2. ARP Reply
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
        / ARP(op=2, hwsrc="aa:bb:cc:dd:ee:01", psrc="192.168.1.1", hwdst="00:11:22:33:44:55", pdst="192.168.1.50"),
        # 3. UDP Demo Request (ephemeral port -> 54321)
        Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:01")
        / IP(src="127.0.0.1", dst="127.0.0.1", ttl=128)
        / UDP(sport=51982, dport=54321)
        / Raw(load=b"hello CodeAlpha"),
        # 4. UDP Demo Reply (54321 -> ephemeral port)
        Ether(src="00:00:00:00:00:01", dst="00:00:00:00:00:01")
        / IP(src="127.0.0.1", dst="127.0.0.1", ttl=128)
        / UDP(sport=54321, dport=51982)
        / Raw(load=b"ack CodeAlpha"),
        # 5. DNS Query
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:01")
        / IP(src="192.168.1.50", dst="8.8.8.8", ttl=64)
        / UDP(sport=53412, dport=53)
        / DNS(id=0x4A21, rd=1, qd=DNSQR(qname="example.com", qtype="A")),
        # 6. DNS Response
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
        / IP(src="8.8.8.8", dst="192.168.1.50", ttl=57)
        / UDP(sport=53, dport=53412)
        / DNS(
            id=0x4A21,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="example.com", qtype="A"),
            an=DNSRR(rrname="example.com", type="A", ttl=300, rdata="93.184.216.34"),
        ),
        # 7. TCP SYN
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:01")
        / IP(src="192.168.1.50", dst="93.184.216.34", ttl=64)
        / TCP(sport=55120, dport=443, flags="S", seq=1000, ack=0, window=64240),
        # 8. TCP SYN-ACK
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
        / IP(src="93.184.216.34", dst="192.168.1.50", ttl=55)
        / TCP(sport=443, dport=55120, flags="SA", seq=2000, ack=1001, window=65535),
        # 9. TCP TLS Encrypted Payload
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:01")
        / IP(src="192.168.1.50", dst="93.184.216.34", ttl=64)
        / TCP(sport=55120, dport=443, flags="PA", seq=1001, ack=2001, window=64240)
        / Raw(load=b"\x16\x03\x01\x00\x20" + b"\xab\xcd\xef\x01" * 8),
        # 10. ICMP Echo Request
        Ether(src="00:11:22:33:44:55", dst="aa:bb:cc:dd:ee:01")
        / IP(src="192.168.1.50", dst="8.8.8.8", ttl=64)
        / ICMP(type=8, code=0, id=0x1234, seq=1)
        / Raw(load=b"abcdefghijklmnop"),
        # 11. ICMP Echo Reply
        Ether(src="aa:bb:cc:dd:ee:01", dst="00:11:22:33:44:55")
        / IP(src="8.8.8.8", dst="192.168.1.50", ttl=57)
        / ICMP(type=0, code=0, id=0x1234, seq=1)
        / Raw(load=b"abcdefghijklmnop"),
        # 12. IPv6 ICMPv6 Echo Request
        Ether(src="00:11:22:33:44:55", dst="33:33:00:00:00:01")
        / IPv6(src="fe80::1", dst="fe80::2", hlim=64)
        / ICMPv6EchoRequest(id=1, seq=1, data=b"CodeAlpha-v6"),
    ]
    return packets


def main() -> None:
    out_path = Path(__file__).resolve().parent.parent / "samples" / "sample_capture.pcap"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    packets = build_sample_packets()
    base_ts = 1733600000.0
    writer = RawPcapWriter(str(out_path), linktype=1, sync=True)
    writer.write_header(None)
    try:
        for idx, pkt in enumerate(packets):
            raw = bytes(pkt)
            ts = base_ts + idx * 0.00425
            sec = int(ts)
            usec = int(round((ts - sec) * 1_000_000))
            writer.write_packet(raw, sec=sec, usec=usec, caplen=len(raw), wirelen=len(raw))
    finally:
        writer.close()
    print(f"Wrote {len(packets)} packets to {out_path}")


if __name__ == "__main__":
    main()
