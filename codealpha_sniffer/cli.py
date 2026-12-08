"""Command-line sniffer and offline PCAP inspector sharing the core decoder and UDP demo.

Author: Rajesh Jillella
"""

from __future__ import annotations

import argparse
import sys
import time

from scapy.sendrecv import sniff

from .capture_worker import classify_capture_error, list_capture_interfaces
from .decoder import decode_ipv4_header_raw, decode_scapy_packet
from .display_filter import DisplayFilterError, compile_display_filter
from .models import PacketBuffer, PacketRecord
from .pcap_io import CaptureFileError, load_capture_file
from .udp_demo import UdpDemoError, run_udp_demo


def format_packet_line(rec: PacketRecord) -> str:
    return (
        f"{rec.number:>5}  {rec.time_display:>10}  "
        f"{rec.source:<22} -> {rec.destination:<22}  "
        f"{rec.protocol:<8} {rec.length:>5}B  {rec.info}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cli_sniffer",
        description="CodeAlpha Packet Analyzer CLI — Author: Rajesh Jillella",
    )
    parser.add_argument("--list-interfaces", action="store_true", help="List available capture interfaces")
    parser.add_argument("-i", "--interface", help="Interface name/ID for live capture")
    parser.add_argument("-f", "--filter", default="", help="BPF capture filter (e.g. 'udp port 54321')")
    parser.add_argument("-d", "--display-filter", default="", help="Display filter (e.g. 'udp.port == 54321')")
    parser.add_argument("-r", "--read", help="Read and inspect an offline PCAP or PCAPNG file")
    parser.add_argument("-c", "--count", type=int, default=20, help="Maximum packets to capture (default: 20, 0=unlimited)")
    parser.add_argument("--demo", action="store_true", help="Run the 127.0.0.1:54321 UDP loopback demo")
    parser.add_argument("--verbose", action="store_true", help="Print layer details and payload offset per packet")
    args = parser.parse_args(argv)

    if args.list_interfaces:
        ifaces = list_capture_interfaces()
        if not ifaces:
            print("No capture interfaces found (check Npcap/libpcap availability and privileges).")
            return 1
        for idx, iface in enumerate(ifaces, start=1):
            print(f"{idx}. {iface.display_label} [id={iface.device_id}]")
        return 0

    if args.demo:
        try:
            result = run_udp_demo()
            print(
                f"UDP demo completed in {result.duration_ms:.2f} ms: "
                f"{result.host}:{result.client_port} -> {result.host}:{result.server_port} ({result.request_payload!r}) | "
                f"{result.host}:{result.server_port} -> {result.host}:{result.client_port} ({result.reply_payload!r})"
            )
            return 0
        except UdpDemoError as exc:
            print(f"UDP demo failed: {exc}", file=sys.stderr)
            return 1

    try:
        compiled_filter = compile_display_filter(args.display_filter)
    except DisplayFilterError as exc:
        print(f"Invalid display filter: {exc}", file=sys.stderr)
        return 2

    buf = PacketBuffer()

    def _print_record(rec: PacketRecord) -> None:
        if not compiled_filter.matches(rec):
            return
        print(format_packet_line(rec))
        if args.verbose:
            for layer in rec.layers:
                print(f"    [{layer.name}] {layer.summary}")
                for fld in layer.fields:
                    print(f"      - {fld.name}: {fld.value}")

    if args.read:
        try:
            records = load_capture_file(args.read)
        except CaptureFileError as exc:
            print(f"Error reading file: {exc}", file=sys.stderr)
            return 1
        for rec in records:
            stored = buf.append(rec)
            _print_record(stored)
        return 0

    iface_id = args.interface
    if not iface_id:
        ifaces = list_capture_interfaces()
        if not ifaces:
            print("No capture interfaces available. Use -r <file> for offline analysis.", file=sys.stderr)
            return 1
        iface_id = ifaces[0].device_id
        print(f"Using interface: {ifaces[0].display_label}")

    print(f"Capturing on {iface_id} (filter={args.filter or 'none'})... Press Ctrl+C to stop.")
    try:
        sniff_kwargs: dict[str, object] = {
            "iface": iface_id,
            "prn": lambda pkt: _print_record(buf.append(decode_scapy_packet(pkt, timestamp=time.time()))),
            "store": False,
        }
        if args.filter:
            sniff_kwargs["filter"] = args.filter
        if args.count > 0:
            sniff_kwargs["count"] = args.count
        sniff(**sniff_kwargs)
    except KeyboardInterrupt:
        print("\nCapture stopped by user.")
    except Exception as exc:
        info = classify_capture_error(exc)
        print(f"{info.title}: {info.summary}\nDetails: {info.raw_error}", file=sys.stderr)
        for step in info.guidance:
            print(f"  - {step}", file=sys.stderr)
        return 1
    return 0


__all__ = ["decode_ipv4_header_raw", "format_packet_line", "main"]
