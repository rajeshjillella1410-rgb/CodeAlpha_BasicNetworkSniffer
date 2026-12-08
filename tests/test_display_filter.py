"""Tests for display filter compilation, matching, and invalid filter errors."""

from __future__ import annotations

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from codealpha_sniffer.decoder import decode_scapy_packet
from codealpha_sniffer.display_filter import DisplayFilterError, compile_display_filter


def _sample_records():
    udp_demo = decode_scapy_packet(
        Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=51000, dport=54321) / Raw(load=b"hello CodeAlpha"),
        timestamp=1.0,
        number=1,
    )
    tcp_syn = decode_scapy_packet(
        Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=55000, dport=443, flags="S"),
        timestamp=2.0,
        number=2,
    )
    dns_q = decode_scapy_packet(
        Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=55001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
        timestamp=3.0,
        number=3,
    )
    arp_req = decode_scapy_packet(
        Ether() / ARP(op=1, psrc="192.168.1.10", pdst="192.168.1.1"),
        timestamp=4.0,
        number=4,
    )
    return udp_demo, tcp_syn, dns_q, arp_req


def test_supported_display_filters() -> None:
    udp_demo, tcp_syn, dns_q, arp_req = _sample_records()
    all_recs = [udp_demo, tcp_syn, dns_q, arp_req]

    assert [r.number for r in all_recs if compile_display_filter("").matches(r)] == [1, 2, 3, 4]
    assert [r.number for r in all_recs if compile_display_filter("tcp").matches(r)] == [2]
    assert [r.number for r in all_recs if compile_display_filter("udp").matches(r)] == [1, 3]
    assert [r.number for r in all_recs if compile_display_filter("dns").matches(r)] == [3]
    assert [r.number for r in all_recs if compile_display_filter("arp").matches(r)] == [4]
    assert [r.number for r in all_recs if compile_display_filter("ip.addr == 127.0.0.1").matches(r)] == [1]
    assert [r.number for r in all_recs if compile_display_filter("udp.port == 54321").matches(r)] == [1]
    assert [r.number for r in all_recs if compile_display_filter("tcp.flags.syn == 1").matches(r)] == [2]
    assert [r.number for r in all_recs if compile_display_filter("dns.qry.name == example.com").matches(r)] == [3]
    assert [r.number for r in all_recs if compile_display_filter("(udp and not dns) or arp").matches(r)] == [1, 4]


@pytest.mark.parametrize(
    "bad_expr",
    [
        "unknown_proto",
        "ip.unknown == 1",
        "ip.addr == not_an_ip",
        "udp.port == 99999",
        "udp.port ==",
        "tcp and",
        "(udp",
        "frame.len contains 10",
    ],
)
def test_invalid_display_filters_raise_error(bad_expr: str) -> None:
    with pytest.raises(DisplayFilterError):
        compile_display_filter(bad_expr)
