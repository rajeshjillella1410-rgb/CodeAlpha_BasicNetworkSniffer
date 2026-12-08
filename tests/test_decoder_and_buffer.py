"""Tests for protocol decoding, malformed/fragment/encrypted handling, and PacketBuffer eviction."""

from __future__ import annotations

import time

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import ICMPv6EchoRequest, IPv6
from scapy.layers.l2 import ARP, Ether, Loopback
from scapy.packet import Raw

from codealpha_sniffer.decoder import (
    DLT_EN10MB,
    DLT_NULL,
    decode_ipv4_header_raw,
    decode_raw_packet,
    decode_scapy_packet,
    format_hex_ascii,
)
from codealpha_sniffer.models import DEFAULT_MAX_PACKETS, PacketBuffer


def test_udp_request_and_reply_decoding_with_offsets_and_lengths() -> None:
    req_pkt = (
        Ether(src="00:11:22:33:44:55", dst="00:11:22:33:44:66")
        / IP(src="127.0.0.1", dst="127.0.0.1", ttl=128)
        / UDP(sport=51982, dport=54321)
        / Raw(load=b"hello CodeAlpha")
    )
    rep_pkt = (
        Ether(src="00:11:22:33:44:66", dst="00:11:22:33:44:55")
        / IP(src="127.0.0.1", dst="127.0.0.1", ttl=128)
        / UDP(sport=54321, dport=51982)
        / Raw(load=b"ack CodeAlpha")
    )

    rec1 = decode_scapy_packet(req_pkt, timestamp=100.0, wire_length=128)
    rec2 = decode_scapy_packet(rep_pkt, timestamp=100.002, wire_length=len(bytes(rep_pkt)))

    assert rec1.protocol == "UDP"
    assert rec1.source == "127.0.0.1:51982"
    assert rec1.destination == "127.0.0.1:54321"
    assert rec1.src_port == 51982
    assert rec1.dst_port == 54321
    assert rec1.ttl == 128
    assert rec1.payload_offset == 42  # 14 Eth + 20 IPv4 + 8 UDP
    assert rec1.payload_length == len(b"hello CodeAlpha")
    assert rec1.captured_length == len(bytes(req_pkt))
    assert rec1.wire_length == 128

    frame_fields = {f.name: f.value for f in rec1.layers[0].fields}
    assert frame_fields["Captured Length"] == f"{rec1.captured_length} bytes"
    assert frame_fields["Original Wire Length"] == "128 bytes"
    assert frame_fields["Payload Offset"] == "42 bytes"

    assert rec2.source == "127.0.0.1:54321"
    assert rec2.destination == "127.0.0.1:51982"
    assert "ack CodeAlpha" in rec2.info


def test_tcp_flags_and_header_length() -> None:
    pkt = (
        Ether(src="aa:bb:cc:dd:ee:01", dst="aa:bb:cc:dd:ee:02")
        / IP(src="10.0.0.5", dst="10.0.0.10", ttl=64)
        / TCP(sport=44112, dport=80, flags="SA", seq=1234, ack=5678, window=8192)
    )
    rec = decode_scapy_packet(pkt, timestamp=1.0)
    assert rec.protocol == "TCP"
    assert rec.tcp_flags == {"syn", "ack"}
    assert rec.payload_offset == 54  # 14 + 20 + 20
    assert rec.payload_length == 0
    tcp_layer = next(layer for layer in rec.layers if "TCP" in layer.name)
    fields = {f.name: f.value for f in tcp_layer.fields}
    assert "SYN" in fields["Flags"] and "ACK" in fields["Flags"]
    assert "20 bytes" in fields["Header Length (Data Offset)"]


def test_icmp_echo_and_dns_and_arp_and_ipv6() -> None:
    eth_kw = {"src": "00:11:22:33:44:55", "dst": "aa:bb:cc:dd:ee:01"}
    icmp_pkt = Ether(**eth_kw) / IP(src="192.168.1.2", dst="8.8.8.8") / ICMP(type=8, code=0, id=0x22, seq=7) / Raw(load=b"ping")
    icmp_rec = decode_scapy_packet(icmp_pkt, timestamp=1.0)
    assert icmp_rec.protocol == "ICMP"
    assert icmp_rec.icmp_type == 8
    assert icmp_rec.icmp_code == 0
    assert icmp_rec.payload_offset == 42

    dns_pkt = (
        Ether(**eth_kw)
        / IP(src="192.168.1.2", dst="1.1.1.1")
        / UDP(sport=50000, dport=53)
        / DNS(id=0x1234, qr=1, qd=DNSQR(qname="codealpha.tech"), an=DNSRR(rrname="codealpha.tech", rdata="1.2.3.4"))
    )
    dns_rec = decode_scapy_packet(dns_pkt, timestamp=1.0)
    assert dns_rec.protocol == "DNS"
    assert dns_rec.dns_qname == "codealpha.tech"
    assert "dns" in dns_rec.protocols

    arp_pkt = Ether(**eth_kw) / ARP(op=1, psrc="192.168.1.2", pdst="192.168.1.1")
    arp_rec = decode_scapy_packet(arp_pkt, timestamp=1.0)
    assert arp_rec.protocol == "ARP"
    assert arp_rec.arp_psrc == "192.168.1.2"
    assert arp_rec.payload_offset is None

    v6_pkt = Ether(**eth_kw) / IPv6(src="::1", dst="::1") / ICMPv6EchoRequest(id=1, seq=1)
    v6_rec = decode_scapy_packet(v6_pkt, timestamp=1.0)
    assert v6_rec.protocol == "ICMPv6"
    assert v6_rec.icmpv6_type == 128


def test_fragment_and_encrypted_payload_not_decoded_as_app_messages() -> None:
    frag_pkt = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2", flags="MF", frag=1, proto=17)
        / Raw(load=b"GET /secret HTTP/1.1\r\n")
    )
    frag_rec = decode_scapy_packet(frag_pkt, timestamp=1.0)
    assert frag_rec.is_fragment is True
    assert frag_rec.protocol == "IPv4 Fragment"
    assert "GET /secret" not in frag_rec.info
    assert all("GET /secret" not in f.value for layer in frag_rec.layers for f in layer.fields)

    tls_pkt = (
        Ether()
        / IP(src="10.0.0.1", dst="10.0.0.2")
        / TCP(sport=51000, dport=443, flags="PA")
        / Raw(load=b"\x16\x03\x03\x00\x10HelloSecretBytes")
    )
    tls_rec = decode_scapy_packet(tls_pkt, timestamp=1.0)
    assert tls_rec.is_encrypted is True
    assert "Encrypted" in tls_rec.protocol
    assert "HelloSecretBytes" not in tls_rec.info
    assert all("HelloSecretBytes" not in f.value for layer in tls_rec.layers for f in layer.fields)


def test_malformed_packet_remains_selectable_with_bytes() -> None:
    # Ethernet header (14 bytes) + truncated/corrupt IPv4 header with IHL=5 but only 10 bytes
    bad_ip_bytes = bytes(Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb", type=0x0800)) + b"\x45\x00\x00\x3c\x00\x01\x00\x00\x40\x11"
    rec = decode_raw_packet(bad_ip_bytes, timestamp=1.0, linktype=DLT_EN10MB)
    assert rec.is_malformed is True
    assert rec.raw_bytes == bad_ip_bytes
    assert rec.captured_length == len(bad_ip_bytes)
    assert "malformed" in rec.protocols
    assert len(rec.layers) >= 2
    assert "0000" in format_hex_ascii(rec.raw_bytes)


def test_loopback_dlt_null_decoding_and_standalone_ipv4_decoder() -> None:
    pkt = Loopback(type=2) / IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=40000, dport=54321) / Raw(load=b"hi")
    rec = decode_raw_packet(bytes(pkt), timestamp=1.0, linktype=DLT_NULL)
    assert rec.protocol == "UDP"
    assert rec.source == "127.0.0.1:40000"
    assert rec.payload_offset == 32  # 4 Loopback + 20 IPv4 + 8 UDP

    raw_ip = bytes(IP(src="10.1.2.3", dst="10.4.5.6", ttl=42) / UDP(sport=1111, dport=2222))
    parsed = decode_ipv4_header_raw(raw_ip)
    assert parsed["src"] == "10.1.2.3"
    assert parsed["dst"] == "10.4.5.6"
    assert parsed["ttl"] == 42
    assert parsed["header_length"] == 20


def test_packet_buffer_default_limit_and_eviction() -> None:
    default_buf = PacketBuffer()
    assert default_buf.max_packets == DEFAULT_MAX_PACKETS == 10_000

    buf = PacketBuffer(max_packets=10)
    pkt_bytes = bytes(Ether() / IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=1000, dport=2000))
    base_ts = time.time()
    for i in range(15):
        rec = decode_raw_packet(pkt_bytes, timestamp=base_ts + i * 0.01, linktype=DLT_EN10MB)
        buf.append(rec)

    assert buf.total_received == 15
    assert len(buf) == 10
    assert buf.evicted_count == 5
    retained = buf.all_records()
    assert [r.number for r in retained] == list(range(6, 16))
    assert buf.get_by_number(1) is None
    assert buf.get_by_number(15) is not None
