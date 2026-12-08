"""Packet decoder built on Scapy with explicit malformed, fragment, and encryption handling.

Author: Rajesh Jillella
"""

from __future__ import annotations

import struct
import time
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6ND_NA,
    ICMPv6ND_NS,
    ICMPv6ND_RA,
    ICMPv6ND_RS,
    ICMPv6TimeExceeded,
    IPv6,
    IPv6ExtHdrFragment,
)
from scapy.layers.l2 import ARP, Ether, Loopback
from scapy.packet import Packet, Raw

from .models import PacketRecord, ProtocolField, ProtocolLayer

DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW_ALT = 12
DLT_RAW = 101
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

LINKTYPE_NAMES: dict[int, str] = {
    DLT_NULL: "BSD Loopback / DLT_NULL (0)",
    DLT_EN10MB: "Ethernet / DLT_EN10MB (1)",
    DLT_RAW_ALT: "Raw IP / DLT_RAW (12)",
    DLT_RAW: "Raw IP / DLT_RAW (101)",
    DLT_LINUX_SLL: "Linux Cooked / DLT_LINUX_SLL (113)",
    DLT_LINUX_SLL2: "Linux Cooked v2 / DLT_LINUX_SLL2 (276)",
}

IP_PROTO_NAMES: dict[int, str] = {
    1: "ICMP",
    2: "IGMP",
    6: "TCP",
    17: "UDP",
    41: "IPv6-in-IPv4",
    47: "GRE",
    50: "ESP",
    51: "AH",
    58: "ICMPv6",
    89: "OSPF",
    132: "SCTP",
}

ETHERTYPE_NAMES: dict[int, str] = {
    0x0800: "IPv4",
    0x0806: "ARP",
    0x8100: "802.1Q VLAN",
    0x86DD: "IPv6",
    0x88CC: "LLDP",
}

TCP_FLAG_BITS: list[tuple[int, str]] = [
    (0x01, "FIN"),
    (0x02, "SYN"),
    (0x04, "RST"),
    (0x08, "PSH"),
    (0x10, "ACK"),
    (0x20, "URG"),
    (0x40, "ECE"),
    (0x80, "CWR"),
]

ICMP_TYPE_NAMES: dict[int, str] = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Solicitation",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp Request",
    14: "Timestamp Reply",
}

ICMPV6_TYPE_NAMES: dict[int, str] = {
    1: "Destination Unreachable",
    2: "Packet Too Big",
    3: "Time Exceeded",
    4: "Parameter Problem",
    128: "Echo Request",
    129: "Echo Reply",
    133: "Router Solicitation",
    134: "Router Advertisement",
    135: "Neighbor Solicitation",
    136: "Neighbor Advertisement",
    137: "Redirect",
}

DNS_QTYPE_NAMES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    65: "HTTPS",
    255: "ANY",
}

DNS_RCODE_NAMES: dict[int, str] = {
    0: "NoError",
    1: "FormErr",
    2: "ServFail",
    3: "NXDomain",
    4: "NotImp",
    5: "Refused",
}

ENCRYPTED_TCP_PORTS = {22, 443, 465, 563, 636, 853, 989, 990, 992, 993, 995, 8443}
ENCRYPTED_UDP_PORTS = {443, 853, 8443}


def linktype_display_name(linktype: int) -> str:
    return LINKTYPE_NAMES.get(linktype, f"LinkType ({linktype})")


def format_hex_ascii(data: bytes, bytes_per_line: int = 16) -> str:
    """Format raw packet bytes as offset | hex bytes | ASCII preview."""
    if not data:
        return "(no bytes)"
    lines: list[str] = []
    for offset in range(0, len(data), bytes_per_line):
        chunk = data[offset : offset + bytes_per_line]
        left = " ".join(f"{b:02x}" for b in chunk[:8])
        right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{left:<23}  {right:<23}".rstrip()
        hex_padded = f"{hex_part:<48}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_padded}  |{ascii_part}|")
    return "\n".join(lines)


def _format_tcp_flags(flags_val: Any) -> tuple[list[str], int]:
    try:
        numeric = int(flags_val)
    except (TypeError, ValueError):
        numeric = 0
    names = [name for bit, name in TCP_FLAG_BITS if numeric & bit]
    return names, numeric


def _looks_like_tls_record(payload: bytes) -> bool:
    if len(payload) < 5:
        return False
    content_type = payload[0]
    major = payload[1]
    minor = payload[2]
    return content_type in (0x14, 0x15, 0x16, 0x17) and major == 0x03 and minor in (0, 1, 2, 3, 4)


def _looks_like_dtls_record(payload: bytes) -> bool:
    if len(payload) < 13:
        return False
    return payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0xFE and payload[2] in (0xFF, 0xFD)


def _safe_ascii_preview(payload: bytes, limit: int = 64) -> str | None:
    if not payload:
        return None
    sample = payload[:limit]
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    if printable / len(sample) < 0.85:
        return None
    text = "".join(chr(b) if 32 <= b <= 126 else "." for b in sample)
    if len(payload) > limit:
        text += "..."
    return text


def _decode_dns_name(raw_name: Any) -> str:
    if raw_name is None:
        return "<empty>"
    if isinstance(raw_name, bytes):
        text = raw_name.decode("utf-8", errors="replace")
    else:
        text = str(raw_name)
    return text.rstrip(".") or "."


def decode_ipv4_header_raw(data: bytes) -> dict[str, Any]:
    """Lightweight standalone IPv4 header decoder reusable by CLI and fallback paths."""
    if len(data) < 20:
        raise ValueError(f"Truncated IPv4 header: expected >= 20 bytes, got {len(data)}")
    ver_ihl, tos, total_len, ident, flags_frag, ttl, proto, checksum = struct.unpack(
        "!BBHHHBBH", data[:12]
    )
    version = ver_ihl >> 4
    ihl = ver_ihl & 0x0F
    ihl_bytes = ihl * 4
    if version != 4:
        raise ValueError(f"Invalid IPv4 version: {version}")
    if ihl < 5 or len(data) < ihl_bytes:
        raise ValueError(f"Invalid or truncated IPv4 header length: IHL={ihl} ({ihl_bytes} bytes)")

    src_ip = ".".join(str(b) for b in data[12:16])
    dst_ip = ".".join(str(b) for b in data[16:20])
    flags = (flags_frag >> 13) & 0x07
    frag_offset_units = flags_frag & 0x1FFF
    return {
        "version": version,
        "ihl": ihl,
        "header_length": ihl_bytes,
        "tos": tos,
        "total_length": total_len,
        "identification": ident,
        "flags": flags,
        "df": bool(flags & 0x02),
        "mf": bool(flags & 0x01),
        "frag_offset_bytes": frag_offset_units * 8,
        "ttl": ttl,
        "protocol": proto,
        "protocol_name": IP_PROTO_NAMES.get(proto, f"Proto-{proto}"),
        "checksum": checksum,
        "src": src_ip,
        "dst": dst_ip,
        "payload": data[ihl_bytes:],
    }


def _infer_scapy_linktype(pkt: Packet, explicit_linktype: int | None = None) -> int:
    if explicit_linktype is not None:
        return explicit_linktype
    if isinstance(pkt, Ether):
        return DLT_EN10MB
    if isinstance(pkt, Loopback):
        return DLT_NULL
    if isinstance(pkt, (IP, IPv6)):
        return DLT_RAW
    return DLT_EN10MB


def decode_raw_packet(
    raw_bytes: bytes,
    *,
    timestamp: float | None = None,
    wire_length: int | None = None,
    linktype: int = DLT_EN10MB,
    number: int = 0,
) -> PacketRecord:
    """Decode raw packet bytes with a given link-layer type into a PacketRecord."""
    ts = float(timestamp if timestamp is not None else time.time())
    pkt: Packet | None = None
    parse_error: str | None = None

    try:
        if linktype == DLT_EN10MB:
            pkt = Ether(raw_bytes)
        elif linktype == DLT_NULL:
            pkt = Loopback(raw_bytes)
        elif linktype in (DLT_RAW, DLT_RAW_ALT):
            if raw_bytes and (raw_bytes[0] >> 4) == 6:
                pkt = IPv6(raw_bytes)
            else:
                pkt = IP(raw_bytes)
        else:
            pkt = Ether(raw_bytes)
    except Exception as exc:  # pragma: no cover - defensive fallback
        parse_error = str(exc)

    if pkt is None:
        return _build_unparsed_record(
            raw_bytes=raw_bytes,
            timestamp=ts,
            wire_length=wire_length,
            linktype=linktype,
            number=number,
            reason=parse_error or "Failed to parse link-layer frame",
        )

    return decode_scapy_packet(
        pkt,
        timestamp=ts,
        wire_length=wire_length,
        linktype=linktype,
        number=number,
        raw_override=raw_bytes,
    )


def _build_unparsed_record(
    *,
    raw_bytes: bytes,
    timestamp: float,
    wire_length: int | None,
    linktype: int,
    number: int,
    reason: str,
) -> PacketRecord:
    cap_len = len(raw_bytes)
    display_len = wire_length if wire_length is not None else cap_len
    frame_fields = [
        ProtocolField("Packet Number", str(number) if number else "Pending"),
        ProtocolField("Captured Length", f"{cap_len} bytes"),
    ]
    if wire_length is not None:
        frame_fields.append(ProtocolField("Original Wire Length", f"{wire_length} bytes"))
    frame_fields.append(ProtocolField("Link-Layer Type", linktype_display_name(linktype)))
    frame_fields.append(ProtocolField("Payload Offset", "Undetermined (malformed frame)"))

    layers = [
        ProtocolLayer("Frame", f"Frame ({cap_len} bytes captured)", frame_fields, 0, cap_len),
        ProtocolLayer(
            "Malformed / Undecoded",
            reason,
            [ProtocolField("Diagnostic", reason), ProtocolField("Bytes Available", f"{cap_len} bytes")],
            0,
            cap_len,
        ),
    ]
    return PacketRecord(
        number=number,
        timestamp=timestamp,
        relative_time=0.0,
        source="Unknown",
        destination="Unknown",
        protocol="Malformed",
        length=display_len,
        captured_length=cap_len,
        wire_length=wire_length,
        info=f"Malformed packet: {reason}",
        raw_bytes=raw_bytes,
        linktype=linktype,
        linktype_name=linktype_display_name(linktype),
        payload_offset=None,
        payload_length=cap_len,
        layers=layers,
        is_malformed=True,
        decode_notes=[reason],
        protocols={"malformed"},
    )


def decode_scapy_packet(
    pkt: Packet,
    *,
    timestamp: float | None = None,
    wire_length: int | None = None,
    linktype: int | None = None,
    number: int = 0,
    raw_override: bytes | None = None,
) -> PacketRecord:
    """Decode a Scapy Packet into a normalized PacketRecord."""
    ts = float(timestamp if timestamp is not None else getattr(pkt, "time", time.time()))
    raw_bytes = raw_override if raw_override is not None else bytes(pkt)
    cap_len = len(raw_bytes)
    detected_wirelen = wire_length if wire_length is not None else getattr(pkt, "wirelen", None)
    if detected_wirelen is not None:
        detected_wirelen = int(detected_wirelen)
    display_len = detected_wirelen if detected_wirelen is not None else cap_len
    resolved_linktype = _infer_scapy_linktype(pkt, linktype)

    layers: list[ProtocolLayer] = []
    protocols: set[str] = set()
    decode_notes: list[str] = []

    is_malformed = False
    is_fragment = False
    is_encrypted = False

    source = "Unknown"
    destination = "Unknown"
    top_protocol = "Unknown"
    info_parts: list[str] = []

    eth_src: str | None = None
    eth_dst: str | None = None
    ip_src: str | None = None
    ip_dst: str | None = None
    ipv6_src: str | None = None
    ipv6_dst: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    ip_proto: int | None = None
    ttl: int | None = None
    tcp_flags: set[str] = set()
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmpv6_type: int | None = None
    icmpv6_code: int | None = None
    dns_qname: str | None = None
    arp_psrc: str | None = None
    arp_pdst: str | None = None

    current_offset = 0
    payload_offset: int | None = None
    payload_length = 0

    try:
        # 1. Link Layer
        if pkt.haslayer(Ether):
            eth = pkt[Ether]
            eth_src = str(eth.src)
            eth_dst = str(eth.dst)
            eth_type = int(eth.type)
            eth_type_name = ETHERTYPE_NAMES.get(eth_type, f"0x{eth_type:04x}")
            protocols.update({"eth", "ethernet"})
            source = eth_src
            destination = eth_dst
            top_protocol = "Ethernet"

            if cap_len < 14:
                is_malformed = True
                decode_notes.append(f"Truncated Ethernet header ({cap_len} < 14 bytes)")
            layers.append(
                ProtocolLayer(
                    name="Ethernet II",
                    summary=f"Src: {eth_src}, Dst: {eth_dst}, Type: {eth_type_name} (0x{eth_type:04x})",
                    fields=[
                        ProtocolField("Destination MAC", eth_dst),
                        ProtocolField("Source MAC", eth_src),
                        ProtocolField("EtherType", f"{eth_type_name} (0x{eth_type:04x})"),
                    ],
                    offset=0,
                    length=min(14, cap_len),
                )
            )
            current_offset = 14
        elif pkt.haslayer(Loopback):
            lb = pkt[Loopback]
            lb_type = int(getattr(lb, "type", 0))
            af_name = "IPv4" if lb_type == 2 else ("IPv6" if lb_type in (24, 28, 30) else f"AF({lb_type})")
            protocols.add("loopback")
            top_protocol = "Loopback"
            layers.append(
                ProtocolLayer(
                    name="Loopback (Null)",
                    summary=f"Family: {af_name} ({lb_type})",
                    fields=[ProtocolField("Address Family", f"{af_name} ({lb_type})")],
                    offset=0,
                    length=min(4, cap_len),
                )
            )
            current_offset = 4

        # 2. ARP Layer
        if pkt.haslayer(ARP):
            arp = pkt[ARP]
            op_val = int(getattr(arp, "op", 0))
            op_name = "Request (who-has)" if op_val == 1 else ("Reply (is-at)" if op_val == 2 else f"Op {op_val}")
            arp_psrc = str(arp.psrc)
            arp_pdst = str(arp.pdst)
            hwsrc = str(arp.hwsrc)
            hwdst = str(arp.hwdst)
            protocols.add("arp")
            top_protocol = "ARP"
            source = arp_psrc
            destination = arp_pdst
            if op_val == 1:
                info_parts = [f"Who has {arp_pdst}? Tell {arp_psrc}"]
            elif op_val == 2:
                info_parts = [f"{arp_psrc} is at {hwsrc}"]
            else:
                info_parts = [f"ARP {op_name}: {arp_psrc} -> {arp_pdst}"]

            arp_bytes = bytes(arp)
            if len(arp_bytes) < 28:
                is_malformed = True
                decode_notes.append(f"Truncated ARP payload ({len(arp_bytes)} < 28 bytes)")
            layers.append(
                ProtocolLayer(
                    name="Address Resolution Protocol (ARP)",
                    summary=f"{op_name}: {arp_psrc} -> {arp_pdst}",
                    fields=[
                        ProtocolField("Hardware Type", str(getattr(arp, "hwtype", ""))),
                        ProtocolField("Protocol Type", f"0x{int(getattr(arp, 'ptype', 0)):04x}"),
                        ProtocolField("Hardware Size", str(getattr(arp, "hwlen", ""))),
                        ProtocolField("Protocol Size", str(getattr(arp, "plen", ""))),
                        ProtocolField("Opcode", f"{op_name} ({op_val})"),
                        ProtocolField("Sender MAC", hwsrc),
                        ProtocolField("Sender IP", arp_psrc),
                        ProtocolField("Target MAC", hwdst),
                        ProtocolField("Target IP", arp_pdst),
                    ],
                    offset=current_offset,
                    length=min(28, len(arp_bytes)),
                )
            )

        # 3. IPv4 Layer
        elif pkt.haslayer(IP):
            ip = pkt[IP]
            ip_bytes = bytes(ip)
            protocols.update({"ip", "ipv4"})
            ip_src = str(ip.src)
            ip_dst = str(ip.dst)
            source = ip_src
            destination = ip_dst
            top_protocol = "IPv4"

            ihl = int(ip.ihl) if ip.ihl is not None else 5
            ihl_bytes = ihl * 4
            total_len = int(ip.len) if ip.len is not None else len(ip_bytes)
            ttl = int(ip.ttl)
            ip_proto = int(ip.proto)
            proto_name = IP_PROTO_NAMES.get(ip_proto, f"Proto-{ip_proto}")
            frag_units = int(ip.frag)
            frag_bytes = frag_units * 8
            flags_str = str(ip.flags)
            mf_set = "MF" in flags_str or (int(ip.flags) & 0x01) != 0

            if len(ip_bytes) < 20 or ihl < 5 or len(ip_bytes) < ihl_bytes or total_len < ihl_bytes:
                is_malformed = True
                decode_notes.append(
                    f"Malformed IPv4 header (captured={len(ip_bytes)}, IHL={ihl_bytes}, total_len={total_len})"
                )
            elif total_len > len(ip_bytes):
                is_malformed = True
                decode_notes.append(
                    f"Truncated IPv4 packet (header total_len={total_len}, captured={len(ip_bytes)})"
                )

            ip_fields = [
                ProtocolField("Version", str(ip.version)),
                ProtocolField("Header Length (IHL)", f"{ihl} ({ihl_bytes} bytes)"),
                ProtocolField("Type of Service / DSCP", f"0x{int(ip.tos):02x}"),
                ProtocolField("Total Length", f"{total_len} bytes"),
                ProtocolField("Identification", f"0x{int(ip.id):04x} ({int(ip.id)})"),
                ProtocolField("Flags", flags_str or "None"),
                ProtocolField("Fragment Offset", f"{frag_bytes} bytes (units={frag_units})"),
                ProtocolField("Time to Live (TTL)", str(ttl)),
                ProtocolField("Protocol", f"{proto_name} ({ip_proto})"),
                ProtocolField("Header Checksum", f"0x{int(ip.chksum or 0):04x}"),
                ProtocolField("Source IP", ip_src),
                ProtocolField("Destination IP", ip_dst),
            ]
            layers.append(
                ProtocolLayer(
                    name="Internet Protocol Version 4 (IPv4)",
                    summary=f"Src: {ip_src}, Dst: {ip_dst}, TTL: {ttl}, Proto: {proto_name}",
                    fields=ip_fields,
                    offset=current_offset,
                    length=min(ihl_bytes, len(ip_bytes)),
                )
            )
            current_offset += min(ihl_bytes, len(ip_bytes))

            if frag_bytes > 0 or mf_set:
                is_fragment = True
                protocols.add("fragment")
                top_protocol = "IPv4 Fragment"
                frag_payload_len = max(0, len(ip_bytes) - ihl_bytes)
                if not is_malformed:
                    payload_offset = current_offset
                    payload_length = frag_payload_len
                info_parts = [
                    f"IPv4 Fragmented {proto_name} (ID=0x{int(ip.id):04x}, Offset={frag_bytes}, MF={int(mf_set)})"
                ]
                layers.append(
                    ProtocolLayer(
                        name="IPv4 Fragment Payload",
                        summary=f"Unreassembled fragment ({frag_payload_len} bytes)",
                        fields=[
                            ProtocolField("Notice", "Payload not decoded as upper-layer message (IP fragment)"),
                            ProtocolField("Fragment Bytes", f"{frag_payload_len} bytes"),
                        ],
                        offset=current_offset,
                        length=frag_payload_len,
                    )
                )
            elif not is_malformed:
                # Decode Transport / ICMP
                (
                    top_protocol,
                    source,
                    destination,
                    src_port,
                    dst_port,
                    tcp_flags,
                    icmp_type,
                    icmp_code,
                    icmpv6_type,
                    icmpv6_code,
                    dns_qname,
                    payload_offset,
                    payload_length,
                    is_encrypted,
                    l4_malformed,
                ) = _decode_upper_layers(
                    pkt=pkt,
                    ip_layer_bytes=ip_bytes,
                    l3_header_len=ihl_bytes,
                    base_offset=current_offset,
                    src_ip=ip_src,
                    dst_ip=ip_dst,
                    layers=layers,
                    protocols=protocols,
                    decode_notes=decode_notes,
                    info_parts=info_parts,
                    default_proto=proto_name,
                )
                if l4_malformed:
                    is_malformed = True

        # 4. IPv6 Layer
        elif pkt.haslayer(IPv6):
            ip6 = pkt[IPv6]
            ip6_bytes = bytes(ip6)
            protocols.add("ipv6")
            ipv6_src = str(ip6.src)
            ipv6_dst = str(ip6.dst)
            source = ipv6_src
            destination = ipv6_dst
            top_protocol = "IPv6"

            nh = int(ip6.nh) if ip6.nh is not None else 59
            nh_name = IP_PROTO_NAMES.get(nh, f"NextHdr-{nh}")
            plen = int(ip6.plen) if ip6.plen is not None else max(0, len(ip6_bytes) - 40)
            hlim = int(ip6.hlim) if ip6.hlim is not None else 64
            ttl = hlim

            if len(ip6_bytes) < 40 or (len(ip6_bytes) - 40) < plen:
                is_malformed = True
                decode_notes.append(
                    f"Truncated IPv6 packet (payload_len={plen}, available={max(0, len(ip6_bytes) - 40)})"
                )

            layers.append(
                ProtocolLayer(
                    name="Internet Protocol Version 6 (IPv6)",
                    summary=f"Src: {ipv6_src}, Dst: {ipv6_dst}, Hop Limit: {hlim}, Next: {nh_name}",
                    fields=[
                        ProtocolField("Version", str(ip6.version)),
                        ProtocolField("Traffic Class", f"0x{int(ip6.tc):02x}"),
                        ProtocolField("Flow Label", f"0x{int(ip6.fl):05x}"),
                        ProtocolField("Payload Length", f"{plen} bytes"),
                        ProtocolField("Next Header", f"{nh_name} ({nh})"),
                        ProtocolField("Hop Limit", str(hlim)),
                        ProtocolField("Source IP", ipv6_src),
                        ProtocolField("Destination IP", ipv6_dst),
                    ],
                    offset=current_offset,
                    length=min(40, len(ip6_bytes)),
                )
            )
            current_offset += min(40, len(ip6_bytes))

            if pkt.haslayer(IPv6ExtHdrFragment):
                is_fragment = True
                protocols.add("fragment")
                top_protocol = "IPv6 Fragment"
                frag_hdr = pkt[IPv6ExtHdrFragment]
                frag_off = int(getattr(frag_hdr, "offset", 0)) * 8
                frag_m = int(getattr(frag_hdr, "m", 0))
                frag_payload_len = max(0, len(ip6_bytes) - 48)
                payload_offset = current_offset + 8 if len(ip6_bytes) >= 48 else None
                payload_length = frag_payload_len
                info_parts = [f"IPv6 Fragment (Offset={frag_off}, M={frag_m})"]
                layers.append(
                    ProtocolLayer(
                        name="IPv6 Fragment Extension",
                        summary=f"Offset: {frag_off}, M: {frag_m}",
                        fields=[
                            ProtocolField("Notice", "Payload not decoded as upper-layer message (IPv6 fragment)"),
                            ProtocolField("Fragment Offset", f"{frag_off} bytes"),
                            ProtocolField("More Fragments", str(frag_m)),
                        ],
                        offset=current_offset,
                        length=min(8, max(0, len(ip6_bytes) - 40)),
                    )
                )
            elif not is_malformed:
                (
                    top_protocol,
                    source,
                    destination,
                    src_port,
                    dst_port,
                    tcp_flags,
                    icmp_type,
                    icmp_code,
                    icmpv6_type,
                    icmpv6_code,
                    dns_qname,
                    payload_offset,
                    payload_length,
                    is_encrypted,
                    l4_malformed,
                ) = _decode_upper_layers(
                    pkt=pkt,
                    ip_layer_bytes=ip6_bytes,
                    l3_header_len=40,
                    base_offset=current_offset,
                    src_ip=ipv6_src,
                    dst_ip=ipv6_dst,
                    layers=layers,
                    protocols=protocols,
                    decode_notes=decode_notes,
                    info_parts=info_parts,
                    default_proto=nh_name,
                )
                if l4_malformed:
                    is_malformed = True

        else:
            # Unknown or truncated/malformed link-layer payload
            rem = max(0, cap_len - current_offset)
            if pkt.haslayer(Ether):
                eth_type = int(pkt[Ether].type)
                if eth_type in (0x0800, 0x86DD, 0x0806):
                    is_malformed = True
                    expected_name = ETHERTYPE_NAMES.get(eth_type, f"0x{eth_type:04x}")
                    note = f"Truncated or malformed {expected_name} payload ({rem} bytes after Ethernet header)"
                    decode_notes.append(note)
                    layers.append(
                        ProtocolLayer(
                            name="Malformed / Truncated Payload",
                            summary=note,
                            fields=[
                                ProtocolField("Diagnostic", note),
                                ProtocolField("Bytes Available", f"{rem} bytes"),
                            ],
                            offset=current_offset,
                            length=rem,
                        )
                    )
                    info_parts = [note]
            if not is_malformed:
                if rem > 0:
                    payload_offset = current_offset
                    payload_length = rem
                    layers.append(
                        ProtocolLayer(
                            name="Undecoded Payload",
                            summary=f"{rem} bytes",
                            fields=[ProtocolField("Length", f"{rem} bytes")],
                            offset=current_offset,
                            length=rem,
                        )
                    )
                info_parts = [f"Link-layer frame ({cap_len} bytes)"]

    except Exception as exc:
        is_malformed = True
        note = f"Decoder exception: {exc}"
        decode_notes.append(note)
        layers.append(
            ProtocolLayer(
                name="Malformed / Decoder Error",
                summary=note,
                fields=[ProtocolField("Error", str(exc))],
                offset=current_offset,
                length=max(0, cap_len - current_offset),
            )
        )

    if is_malformed:
        protocols.add("malformed")
        if top_protocol in ("Unknown", "Ethernet", "IPv4", "IPv6"):
            top_protocol = "Malformed"
        if not info_parts:
            info_parts = ["; ".join(decode_notes) or "Malformed packet"]
        elif decode_notes:
            info_parts.append(f"[Malformed: {decode_notes[0]}]")

    info = " ".join(info_parts).strip() or f"{top_protocol} ({display_len} bytes)"

    # Build Frame metadata layer at index 0
    frame_fields = [
        ProtocolField("Packet Number", str(number) if number else "Assigned on capture"),
        ProtocolField("Arrival Time", f"{ts:.6f} epoch"),
        ProtocolField("Captured Length", f"{cap_len} bytes"),
    ]
    if detected_wirelen is not None:
        frame_fields.append(ProtocolField("Original Wire Length", f"{detected_wirelen} bytes"))
    frame_fields.append(ProtocolField("Link-Layer Type", linktype_display_name(resolved_linktype)))
    if payload_offset is not None:
        frame_fields.append(ProtocolField("Payload Offset", f"{payload_offset} bytes"))
        frame_fields.append(ProtocolField("Payload Length", f"{payload_length} bytes"))
    else:
        frame_fields.append(ProtocolField("Payload Offset", "N/A (undetermined or header-only)"))
    if decode_notes:
        frame_fields.append(ProtocolField("Decode Warnings", "; ".join(decode_notes)))

    frame_layer = ProtocolLayer(
        name="Frame",
        summary=f"{cap_len} bytes captured"
        + (f", {detected_wirelen} bytes on wire" if detected_wirelen is not None else ""),
        fields=frame_fields,
        offset=0,
        length=cap_len,
    )
    layers.insert(0, frame_layer)

    return PacketRecord(
        number=number,
        timestamp=ts,
        relative_time=0.0,
        source=source,
        destination=destination,
        protocol=top_protocol,
        length=display_len,
        captured_length=cap_len,
        wire_length=detected_wirelen,
        info=info,
        raw_bytes=raw_bytes,
        linktype=resolved_linktype,
        linktype_name=linktype_display_name(resolved_linktype),
        payload_offset=payload_offset,
        payload_length=payload_length,
        layers=layers,
        is_malformed=is_malformed,
        is_fragment=is_fragment,
        is_encrypted=is_encrypted,
        decode_notes=decode_notes,
        protocols=protocols,
        eth_src=eth_src,
        eth_dst=eth_dst,
        ip_src=ip_src,
        ip_dst=ip_dst,
        ipv6_src=ipv6_src,
        ipv6_dst=ipv6_dst,
        src_port=src_port,
        dst_port=dst_port,
        ip_proto=ip_proto,
        ttl=ttl,
        tcp_flags=tcp_flags,
        icmp_type=icmp_type,
        icmp_code=icmp_code,
        icmpv6_type=icmpv6_type,
        icmpv6_code=icmpv6_code,
        dns_qname=dns_qname,
        arp_psrc=arp_psrc,
        arp_pdst=arp_pdst,
    )


def _decode_upper_layers(
    *,
    pkt: Packet,
    ip_layer_bytes: bytes,
    l3_header_len: int,
    base_offset: int,
    src_ip: str,
    dst_ip: str,
    layers: list[ProtocolLayer],
    protocols: set[str],
    decode_notes: list[str],
    info_parts: list[str],
    default_proto: str,
) -> tuple[Any, ...]:
    source = src_ip
    destination = dst_ip
    top_protocol = default_proto
    src_port: int | None = None
    dst_port: int | None = None
    tcp_flags: set[str] = set()
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmpv6_type: int | None = None
    icmpv6_code: int | None = None
    dns_qname: str | None = None
    payload_offset: int | None = None
    payload_length = 0
    is_encrypted = False
    is_malformed = False

    l4_bytes = ip_layer_bytes[l3_header_len:]

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        protocols.add("tcp")
        top_protocol = "TCP"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        source = f"{src_ip}:{src_port}"
        destination = f"{dst_ip}:{dst_port}"

        dataofs = int(tcp.dataofs) if tcp.dataofs is not None else 5
        hdr_len = dataofs * 4
        if len(l4_bytes) < 20 or dataofs < 5 or len(l4_bytes) < hdr_len:
            is_malformed = True
            decode_notes.append(f"Malformed TCP header (available={len(l4_bytes)}, dataofs={hdr_len})")
            hdr_len = min(len(l4_bytes), max(20, hdr_len))

        flag_names, flag_num = _format_tcp_flags(tcp.flags)
        tcp_flags = {f.lower() for f in flag_names}
        flags_display = ", ".join(flag_names) if flag_names else "NONE"

        tcp_payload = bytes(tcp.payload) if tcp.payload else b""
        if not is_malformed:
            payload_offset = base_offset + hdr_len
            payload_length = len(tcp_payload)

        layers.append(
            ProtocolLayer(
                name="Transmission Control Protocol (TCP)",
                summary=f"Src Port: {src_port}, Dst Port: {dst_port}, Flags: [{flags_display}], Seq: {tcp.seq}, Ack: {tcp.ack}",
                fields=[
                    ProtocolField("Source Port", str(src_port)),
                    ProtocolField("Destination Port", str(dst_port)),
                    ProtocolField("Sequence Number", str(tcp.seq)),
                    ProtocolField("Acknowledgment Number", str(tcp.ack)),
                    ProtocolField("Header Length (Data Offset)", f"{dataofs} ({hdr_len} bytes)"),
                    ProtocolField("Flags", f"[{flags_display}] (0x{flag_num:02x})"),
                    ProtocolField("Window Size", str(tcp.window)),
                    ProtocolField("Checksum", f"0x{int(tcp.chksum or 0):04x}"),
                    ProtocolField("Urgent Pointer", str(tcp.urgptr)),
                ],
                offset=base_offset,
                length=hdr_len,
            )
        )

        if tcp_payload:
            encrypted_port = src_port in ENCRYPTED_TCP_PORTS or dst_port in ENCRYPTED_TCP_PORTS
            if _looks_like_tls_record(tcp_payload) or (encrypted_port and not tcp_payload.startswith(b"SSH-")):
                is_encrypted = True
                protocols.add("encrypted")
                top_protocol = "TLS / Encrypted" if (src_port == 443 or dst_port == 443 or _looks_like_tls_record(tcp_payload)) else "TCP (Encrypted)"
                layers.append(
                    ProtocolLayer(
                        name="Encrypted Payload",
                        summary=f"Encrypted / opaque payload ({len(tcp_payload)} bytes)",
                        fields=[
                            ProtocolField("Notice", "Encrypted data is not decoded as plaintext application messages"),
                            ProtocolField("Payload Length", f"{len(tcp_payload)} bytes"),
                        ],
                        offset=payload_offset,
                        length=len(tcp_payload),
                    )
                )
                info_parts.append(
                    f"{src_port} -> {dst_port} [{flags_display}] Encrypted payload ({len(tcp_payload)} bytes)"
                )
            elif pkt.haslayer(DNS) and not is_malformed:
                dns_qname, dns_info, dns_malformed = _append_dns_layer(
                    pkt[DNS], payload_offset, len(tcp_payload), layers, protocols, decode_notes
                )
                if dns_malformed:
                    is_malformed = True
                top_protocol = "DNS"
                info_parts.append(dns_info)
            else:
                preview = _safe_ascii_preview(tcp_payload)
                p_fields = [ProtocolField("Payload Length", f"{len(tcp_payload)} bytes")]
                if preview is not None:
                    p_fields.append(ProtocolField("ASCII Preview", preview))
                layers.append(
                    ProtocolLayer(
                        name="TCP Payload",
                        summary=f"{len(tcp_payload)} bytes",
                        fields=p_fields,
                        offset=payload_offset,
                        length=len(tcp_payload),
                    )
                )
                info_parts.append(
                    f"{src_port} -> {dst_port} [{flags_display}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window} Len={len(tcp_payload)}"
                )
        else:
            info_parts.append(
                f"{src_port} -> {dst_port} [{flags_display}] Seq={tcp.seq} Ack={tcp.ack} Win={tcp.window} Len=0"
            )

    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        protocols.add("udp")
        top_protocol = "UDP"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        source = f"{src_ip}:{src_port}"
        destination = f"{dst_ip}:{dst_port}"

        udp_len = int(udp.len) if udp.len is not None else len(l4_bytes)
        if len(l4_bytes) < 8 or udp_len < 8 or udp_len > len(l4_bytes):
            is_malformed = True
            decode_notes.append(f"Malformed UDP header/length (udp_len={udp_len}, available={len(l4_bytes)})")

        udp_payload = bytes(udp.payload) if udp.payload else b""
        if not is_malformed:
            payload_offset = base_offset + 8
            payload_length = len(udp_payload)

        layers.append(
            ProtocolLayer(
                name="User Datagram Protocol (UDP)",
                summary=f"Src Port: {src_port}, Dst Port: {dst_port}, Length: {udp_len}",
                fields=[
                    ProtocolField("Source Port", str(src_port)),
                    ProtocolField("Destination Port", str(dst_port)),
                    ProtocolField("Length", f"{udp_len} bytes"),
                    ProtocolField("Checksum", f"0x{int(udp.chksum or 0):04x}"),
                ],
                offset=base_offset,
                length=min(8, len(l4_bytes)),
            )
        )

        if pkt.haslayer(DNS) and not is_malformed:
            dns_qname, dns_info, dns_malformed = _append_dns_layer(
                pkt[DNS], payload_offset, len(udp_payload), layers, protocols, decode_notes
            )
            if dns_malformed:
                is_malformed = True
                info_parts.append(f"{src_port} -> {dst_port} Malformed DNS ({len(udp_payload)} bytes)")
            else:
                top_protocol = "DNS"
                info_parts.append(dns_info)
        elif udp_payload:
            encrypted_udp = (
                src_port in ENCRYPTED_UDP_PORTS
                or dst_port in ENCRYPTED_UDP_PORTS
                or _looks_like_dtls_record(udp_payload)
            )
            if encrypted_udp:
                is_encrypted = True
                protocols.add("encrypted")
                top_protocol = "QUIC / Encrypted" if (src_port == 443 or dst_port == 443) else "UDP (Encrypted)"
                layers.append(
                    ProtocolLayer(
                        name="Encrypted Payload",
                        summary=f"Encrypted / opaque UDP payload ({len(udp_payload)} bytes)",
                        fields=[
                            ProtocolField("Notice", "Encrypted data is not decoded as plaintext application messages"),
                            ProtocolField("Payload Length", f"{len(udp_payload)} bytes"),
                        ],
                        offset=payload_offset,
                        length=len(udp_payload),
                    )
                )
                info_parts.append(f"{src_port} -> {dst_port} Encrypted payload ({len(udp_payload)} bytes)")
            elif (src_port == 53 or dst_port == 53) and not pkt.haslayer(DNS):
                is_malformed = True
                decode_notes.append("UDP port 53 payload could not be decoded as valid DNS")
                layers.append(
                    ProtocolLayer(
                        name="Malformed DNS Payload",
                        summary=f"Unparsed DNS bytes ({len(udp_payload)} bytes)",
                        fields=[ProtocolField("Payload Length", f"{len(udp_payload)} bytes")],
                        offset=payload_offset,
                        length=len(udp_payload),
                    )
                )
                info_parts.append(f"{src_port} -> {dst_port} Malformed DNS ({len(udp_payload)} bytes)")
            else:
                preview = _safe_ascii_preview(udp_payload)
                p_fields = [ProtocolField("Payload Length", f"{len(udp_payload)} bytes")]
                if preview is not None:
                    p_fields.append(ProtocolField("ASCII Preview", preview))
                layers.append(
                    ProtocolLayer(
                        name="UDP Payload",
                        summary=f"{len(udp_payload)} bytes" + (f" ({preview})" if preview else ""),
                        fields=p_fields,
                        offset=payload_offset,
                        length=len(udp_payload),
                    )
                )
                suffix = f' "{preview}"' if preview else ""
                info_parts.append(f"{src_port} -> {dst_port} Len={len(udp_payload)}{suffix}")
        else:
            info_parts.append(f"{src_port} -> {dst_port} Len=0")

    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        protocols.add("icmp")
        top_protocol = "ICMP"
        icmp_type = int(icmp.type)
        icmp_code = int(icmp.code)
        type_name = ICMP_TYPE_NAMES.get(icmp_type, f"Type {icmp_type}")

        if len(l4_bytes) < 8:
            is_malformed = True
            decode_notes.append(f"Truncated ICMP header ({len(l4_bytes)} < 8 bytes)")

        icmp_payload = bytes(icmp.payload) if icmp.payload else b""
        if not is_malformed:
            payload_offset = base_offset + 8
            payload_length = len(icmp_payload)

        icmp_fields = [
            ProtocolField("Type", f"{icmp_type} ({type_name})"),
            ProtocolField("Code", str(icmp_code)),
            ProtocolField("Checksum", f"0x{int(icmp.chksum or 0):04x}"),
        ]
        ident = getattr(icmp, "id", None)
        seq = getattr(icmp, "seq", None)
        if icmp_type in (0, 8) and ident is not None:
            icmp_fields.append(ProtocolField("Identifier", f"0x{int(ident):04x} ({int(ident)})"))
            icmp_fields.append(ProtocolField("Sequence Number", str(int(seq or 0))))

        layers.append(
            ProtocolLayer(
                name="Internet Control Message Protocol (ICMP)",
                summary=f"Type: {icmp_type} ({type_name}), Code: {icmp_code}",
                fields=icmp_fields,
                offset=base_offset,
                length=min(8, len(l4_bytes)),
            )
        )
        extra = f" id=0x{int(ident):04x} seq={int(seq or 0)}" if icmp_type in (0, 8) and ident is not None else ""
        info_parts.append(f"{type_name} (type={icmp_type}, code={icmp_code}){extra}")

    elif any(
        pkt.haslayer(cls)
        for cls in (
            ICMPv6EchoRequest,
            ICMPv6EchoReply,
            ICMPv6ND_NS,
            ICMPv6ND_NA,
            ICMPv6ND_RS,
            ICMPv6ND_RA,
            ICMPv6DestUnreach,
            ICMPv6TimeExceeded,
        )
    ):
        icmp6_layer = None
        for cls in (
            ICMPv6EchoRequest,
            ICMPv6EchoReply,
            ICMPv6ND_NS,
            ICMPv6ND_NA,
            ICMPv6ND_RS,
            ICMPv6ND_RA,
            ICMPv6DestUnreach,
            ICMPv6TimeExceeded,
        ):
            if pkt.haslayer(cls):
                icmp6_layer = pkt[cls]
                break
        if icmp6_layer is not None:
            protocols.add("icmpv6")
            top_protocol = "ICMPv6"
            icmpv6_type = int(getattr(icmp6_layer, "type", 0))
            icmpv6_code = int(getattr(icmp6_layer, "code", 0))
            t_name = ICMPV6_TYPE_NAMES.get(icmpv6_type, f"Type {icmpv6_type}")
            icmp6_payload = bytes(icmp6_layer.payload) if icmp6_layer.payload else b""
            payload_offset = base_offset + 8 if len(l4_bytes) >= 8 else base_offset + len(l4_bytes)
            payload_length = len(icmp6_payload)
            fields = [
                ProtocolField("Type", f"{icmpv6_type} ({t_name})"),
                ProtocolField("Code", str(icmpv6_code)),
                ProtocolField("Checksum", f"0x{int(getattr(icmp6_layer, 'cksum', 0) or 0):04x}"),
            ]
            if hasattr(icmp6_layer, "tgt"):
                fields.append(ProtocolField("Target Address", str(icmp6_layer.tgt)))
            layers.append(
                ProtocolLayer(
                    name="Internet Control Message Protocol v6 (ICMPv6)",
                    summary=f"Type: {icmpv6_type} ({t_name}), Code: {icmpv6_code}",
                    fields=fields,
                    offset=base_offset,
                    length=min(8, len(l4_bytes)),
                )
            )
            info_parts.append(f"{t_name} (type={icmpv6_type}, code={icmpv6_code})")
    else:
        if l4_bytes:
            payload_offset = base_offset
            payload_length = len(l4_bytes)
            layers.append(
                ProtocolLayer(
                    name=f"{default_proto} Payload",
                    summary=f"{len(l4_bytes)} bytes",
                    fields=[ProtocolField("Payload Length", f"{len(l4_bytes)} bytes")],
                    offset=base_offset,
                    length=len(l4_bytes),
                )
            )
        info_parts.append(f"{default_proto} ({len(l4_bytes)} bytes)")

    return (
        top_protocol,
        source,
        destination,
        src_port,
        dst_port,
        tcp_flags,
        icmp_type,
        icmp_code,
        icmpv6_type,
        icmpv6_code,
        dns_qname,
        payload_offset,
        payload_length,
        is_encrypted,
        is_malformed,
    )


def _append_dns_layer(
    dns: DNS,
    offset: int | None,
    length: int,
    layers: list[ProtocolLayer],
    protocols: set[str],
    decode_notes: list[str],
) -> tuple[str | None, str, bool]:
    """Decode DNS layer fields and return (qname, info_summary, is_malformed)."""
    if length < 12:
        decode_notes.append(f"Truncated DNS header ({length} < 12 bytes)")
        return None, "Malformed DNS", True

    qr = int(getattr(dns, "qr", 0) or 0)
    qr_str = "Response" if qr == 1 else "Query"
    txid = int(getattr(dns, "id", 0) or 0)
    rcode = int(getattr(dns, "rcode", 0) or 0)
    rcode_str = DNS_RCODE_NAMES.get(rcode, f"RCODE-{rcode}")
    qdcount = int(getattr(dns, "qdcount", None) if getattr(dns, "qdcount", None) is not None else (1 if dns.qd is not None else 0))
    ancount = int(getattr(dns, "ancount", None) if getattr(dns, "ancount", None) is not None else (1 if dns.an is not None else 0))

    qname: str | None = None
    qtype_str = ""
    fields: list[ProtocolField] = [
        ProtocolField("Transaction ID", f"0x{txid:04x}"),
        ProtocolField("Type", qr_str),
        ProtocolField("Opcode", str(getattr(dns, "opcode", 0))),
        ProtocolField(
            "Flags",
            f"AA={getattr(dns, 'aa', 0)}, TC={getattr(dns, 'tc', 0)}, RD={getattr(dns, 'rd', 0)}, RA={getattr(dns, 'ra', 0)}",
        ),
        ProtocolField("Response Code", f"{rcode_str} ({rcode})"),
        ProtocolField("Questions", str(qdcount)),
        ProtocolField("Answers", str(ancount)),
    ]

    qd_items = list(dns.qd) if isinstance(dns.qd, list) else ([dns.qd] if dns.qd is not None else [])
    first_qr = next((item for item in qd_items if isinstance(item, DNSQR)), None)
    if first_qr is not None:
        qname = _decode_dns_name(first_qr.qname)
        qtype_val = int(getattr(first_qr, "qtype", 1) or 1)
        qtype_str = DNS_QTYPE_NAMES.get(qtype_val, f"TYPE{qtype_val}")
        fields.append(ProtocolField("Query Name", qname))
        fields.append(ProtocolField("Query Type", f"{qtype_str} ({qtype_val})"))
        fields.append(ProtocolField("Query Class", str(getattr(first_qr, "qclass", 1))))

    answers_summary: list[str] = []
    if ancount > 0 and dns.an is not None:
        an_items: list[DNSRR] = []
        if isinstance(dns.an, list):
            an_items = [item for item in dns.an if isinstance(item, DNSRR)][:8]
        else:
            rr = dns.an
            while rr is not None and isinstance(rr, DNSRR) and len(an_items) < 8:
                an_items.append(rr)
                rr = rr.payload if isinstance(rr.payload, DNSRR) else None

        for seen, rr in enumerate(an_items, start=1):
            rr_name = _decode_dns_name(getattr(rr, "rrname", ""))
            rr_type_val = int(getattr(rr, "type", 0) or 0)
            rr_type = DNS_QTYPE_NAMES.get(rr_type_val, f"TYPE{rr_type_val}")
            rdata = getattr(rr, "rdata", "")
            if isinstance(rdata, bytes):
                rdata = rdata.decode("utf-8", errors="replace")
            fields.append(ProtocolField(f"Answer #{seen}", f"{rr_name} {rr_type} {rdata}"))
            answers_summary.append(f"{rr_type} {rdata}")

    # Check if Scapy left unparsed Raw data inside DNS or truncated question
    if qdcount > 0 and qname is None:
        decode_notes.append("Malformed or truncated DNS question section")
        return None, "Malformed DNS question", True

    protocols.add("dns")
    summary_q = f" {qtype_str} {qname}".strip() if qname else ""
    summary = f"Standard {qr_str.lower()} 0x{txid:04x} {summary_q}".strip()
    if answers_summary:
        summary += f" -> {', '.join(answers_summary)}"

    layers.append(
        ProtocolLayer(
            name="Domain Name System (DNS)",
            summary=summary,
            fields=fields,
            offset=offset,
            length=length,
        )
    )
    return qname, summary, False
