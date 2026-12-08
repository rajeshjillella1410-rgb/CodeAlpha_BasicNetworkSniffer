"""PCAP and PCAPNG file reading and PCAP export with link-layer validation.

Author: Rajesh Jillella
"""

from __future__ import annotations

from pathlib import Path
from typing import Sequence

from scapy.utils import PcapNgReader, PcapReader, RawPcapWriter

from .decoder import DLT_EN10MB, decode_raw_packet, decode_scapy_packet, linktype_display_name
from .models import PacketRecord


class CaptureFileError(Exception):
    """Raised when opening or exporting a capture file fails."""


class IncompatibleLinkTypeError(CaptureFileError):
    """Raised when selected packets have incompatible link-layer types for a single PCAP."""

    def __init__(self, linktypes: set[int]) -> None:
        self.linktypes = sorted(linktypes)
        names = ", ".join(linktype_display_name(lt) for lt in self.linktypes)
        super().__init__(
            "Cannot export packets with incompatible link-layer types into a single PCAP file.\n\n"
            f"Selected packets contain multiple link-layer types: {names}.\n\n"
            "A standard PCAP file header supports only one link-layer type. "
            "Apply a display filter or capture from a single link-layer type before exporting."
        )


def load_capture_file(file_path: str | Path, max_packets: int | None = None) -> list[PacketRecord]:
    """Load packets from a .pcap or .pcapng file into normalized PacketRecord objects."""
    path = Path(file_path)
    if not path.is_file():
        raise CaptureFileError(f"Capture file does not exist: {path}")

    suffix = path.suffix.lower()
    records: list[PacketRecord] = []

    try:
        if suffix == ".pcapng":
            reader = PcapNgReader(str(path))
        elif suffix in (".pcap", ".cap"):
            reader = PcapReader(str(path))
        else:
            # Try PcapReader first, fallback to PcapNgReader
            try:
                reader = PcapReader(str(path))
            except Exception:
                reader = PcapNgReader(str(path))

        with reader:
            default_lt = getattr(reader, "linktype", DLT_EN10MB)
            for idx, pkt in enumerate(reader, start=1):
                if max_packets is not None and idx > max_packets:
                    break
                lt = getattr(pkt, "linktype", None)
                if lt is None:
                    lt = default_lt
                wirelen = getattr(pkt, "wirelen", None)
                ts = float(getattr(pkt, "time", 0.0))
                raw_bytes = bytes(pkt)
                rec = decode_scapy_packet(
                    pkt,
                    timestamp=ts,
                    wire_length=int(wirelen) if wirelen is not None else None,
                    linktype=int(lt) if lt is not None else None,
                    raw_override=raw_bytes,
                )
                records.append(rec)
    except CaptureFileError:
        raise
    except Exception as exc:
        raise CaptureFileError(f"Failed to read capture file '{path.name}': {exc}") from exc

    return records


def export_pcap_file(file_path: str | Path, records: Sequence[PacketRecord]) -> int:
    """Export selected PacketRecord objects to a standard PCAP file.

    Validates that all records share a single compatible link-layer type before writing.
    """
    if not records:
        raise CaptureFileError("No packets are available in the selected export scope.")

    linktypes = {rec.linktype for rec in records}
    if len(linktypes) > 1:
        raise IncompatibleLinkTypeError(linktypes)

    target_linktype = next(iter(linktypes))
    path = Path(file_path)

    try:
        writer = RawPcapWriter(str(path), linktype=target_linktype, sync=True)
        writer.write_header(None)
        try:
            for rec in records:
                sec = int(rec.timestamp)
                usec = int(round((rec.timestamp - sec) * 1_000_000))
                if usec >= 1_000_000:
                    sec += 1
                    usec -= 1_000_000
                wirelen = rec.wire_length if rec.wire_length is not None else rec.captured_length
                writer.write_packet(
                    rec.raw_bytes,
                    sec=sec,
                    usec=usec,
                    caplen=rec.captured_length,
                    wirelen=wirelen,
                )
        finally:
            writer.close()
    except CaptureFileError:
        raise
    except Exception as exc:
        raise CaptureFileError(f"Failed to export PCAP file '{path.name}': {exc}") from exc

    return len(records)


def build_synthetic_packet_record(raw_bytes: bytes, linktype: int, timestamp: float) -> PacketRecord:
    """Convenience helper for tests and sample generation."""
    return decode_raw_packet(raw_bytes, timestamp=timestamp, wire_length=len(raw_bytes), linktype=linktype)
