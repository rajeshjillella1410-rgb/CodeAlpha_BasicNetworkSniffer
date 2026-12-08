"""Tests for PCAP/PCAPNG I/O, bounded capture queue, error classification, UDP demo, and CLI."""

from __future__ import annotations

from pathlib import Path
import socket
import subprocess
import sys

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import Ether, Loopback
from scapy.utils import PcapNgWriter

from codealpha_sniffer.capture_worker import (
    BoundedCaptureQueue,
    _classify_interface_kind,
    classify_capture_error,
)
from codealpha_sniffer.decoder import DLT_EN10MB, DLT_NULL, decode_raw_packet
from codealpha_sniffer.display_filter import compile_display_filter
from codealpha_sniffer.pcap_io import IncompatibleLinkTypeError, export_pcap_file, load_capture_file
from codealpha_sniffer.udp_demo import DEMO_SERVER_PORT, UdpDemoError, run_udp_demo


def test_sample_capture_loads_filters_and_exports(tmp_path: Path) -> None:
    sample_path = Path(__file__).resolve().parent.parent / "samples" / "sample_capture.pcap"
    assert sample_path.is_file()

    records = load_capture_file(sample_path)
    assert len(records) == 12

    flt = compile_display_filter("udp.port == 54321")
    filtered = [r for r in records if flt.matches(r)]
    assert len(filtered) == 2
    assert filtered[0].dst_port == 54321
    assert filtered[1].src_port == 54321

    out_pcap = tmp_path / "filtered_udp_demo.pcap"
    written = export_pcap_file(out_pcap, filtered)
    assert written == 2
    assert out_pcap.is_file()

    reloaded = load_capture_file(out_pcap)
    assert len(reloaded) == 2
    assert "hello CodeAlpha" in reloaded[0].info
    assert "ack CodeAlpha" in reloaded[1].info


def test_pcapng_loading(tmp_path: Path) -> None:
    pcapng_path = tmp_path / "test.pcapng"
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=1234, dport=5678)
    writer = PcapNgWriter(str(pcapng_path))
    writer.write(pkt)
    writer.close()

    records = load_capture_file(pcapng_path)
    assert len(records) == 1
    assert records[0].protocol == "UDP"
    assert records[0].src_port == 1234


def test_export_rejects_incompatible_linktypes(tmp_path: Path) -> None:
    eth_rec = decode_raw_packet(
        bytes(Ether() / IP(src="1.1.1.1", dst="2.2.2.2") / UDP(sport=100, dport=200)),
        timestamp=1.0,
        linktype=DLT_EN10MB,
    )
    null_rec = decode_raw_packet(
        bytes(Loopback(type=2) / IP(src="127.0.0.1", dst="127.0.0.1") / UDP(sport=100, dport=200)),
        timestamp=2.0,
        linktype=DLT_NULL,
    )

    out_pcap = tmp_path / "mixed.pcap"
    with pytest.raises(IncompatibleLinkTypeError):
        export_pcap_file(out_pcap, [eth_rec, null_rec])
    assert not out_pcap.exists()


def test_bounded_capture_queue_counts_drops() -> None:
    q = BoundedCaptureQueue(maxsize=3)
    assert q.push_nowait(b"a", 1.0, 1, DLT_EN10MB) is True
    assert q.push_nowait(b"b", 2.0, 1, DLT_EN10MB) is True
    assert q.push_nowait(b"c", 3.0, 1, DLT_EN10MB) is True
    assert q.push_nowait(b"d", 4.0, 1, DLT_EN10MB) is False
    assert q.push_nowait(b"e", 5.0, 1, DLT_EN10MB) is False
    assert q.dropped_count == 2
    batch = q.drain_batch(10)
    assert len(batch) == 3


def test_interface_kind_and_error_classification() -> None:
    is_lb, kind = _classify_interface_kind(
        r"\Device\NPF_Loopback", "Npcap Loopback Adapter", r"\Device\NPF_Loopback", ("127.0.0.1",)
    )
    assert is_lb is True
    assert kind == "Loopback"

    missing = classify_capture_error(RuntimeError("No libpcap provider available"), provider_available=False)
    assert missing.category == "missing_provider"
    assert "npcap.com/#download" in missing.npcap_url
    assert missing.diagnostic_cmd == "Get-Service npcap"

    perm = classify_capture_error(PermissionError("Access is denied (AdminOnly)"), provider_available=True)
    assert perm.category == "permission_denied"
    assert any("Administrator" in g for g in perm.guidance)

    ambiguous = classify_capture_error(RuntimeError("Unexpected socket error 999"), provider_available=True)
    assert ambiguous.category == "ambiguous"
    assert "missing" not in ambiguous.title.lower()


def test_udp_demo_success_and_port_in_use() -> None:
    result = run_udp_demo(timeout=1.5)
    assert result.server_port == DEMO_SERVER_PORT
    assert result.client_port > 0
    assert result.client_port != result.server_port
    assert result.request_payload == "hello CodeAlpha"
    assert result.reply_payload == "ack CodeAlpha"

    # Occupy port 54321 and verify clean error reporting
    holder = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        holder.bind(("127.0.0.1", DEMO_SERVER_PORT))
        with pytest.raises(UdpDemoError, match="already in use"):
            run_udp_demo(timeout=0.5)
    finally:
        holder.close()


def test_cli_offline_and_demo() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    res_read = subprocess.run(
        [sys.executable, "cli_sniffer.py", "-r", "samples/sample_capture.pcap", "-d", "udp.port == 54321"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_read.returncode == 0
    assert "hello CodeAlpha" in res_read.stdout
    assert "ack CodeAlpha" in res_read.stdout

    res_demo = subprocess.run(
        [sys.executable, "cli_sniffer.py", "--demo"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_demo.returncode == 0
    assert "hello CodeAlpha" in res_demo.stdout
