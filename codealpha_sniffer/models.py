"""Qt-independent packet data models and bounded packet retention buffer."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from datetime import datetime


DEFAULT_MAX_PACKETS = 10_000
MIN_MAX_PACKETS = 10
MAX_MAX_PACKETS = 250_000


@dataclass(slots=True)
class ProtocolField:
    """Single decoded field inside a protocol layer."""

    name: str
    value: str
    children: list[ProtocolField] = field(default_factory=list)


@dataclass(slots=True)
class ProtocolLayer:
    """Decoded protocol layer shown in the protocol details tree."""

    name: str
    summary: str
    fields: list[ProtocolField] = field(default_factory=list)
    offset: int | None = None
    length: int | None = None


@dataclass(slots=True)
class PacketRecord:
    """Normalized, UI-agnostic representation of a captured or loaded packet."""

    number: int
    timestamp: float
    relative_time: float
    source: str
    destination: str
    protocol: str
    length: int
    captured_length: int
    wire_length: int | None
    info: str
    raw_bytes: bytes
    linktype: int
    linktype_name: str
    payload_offset: int | None
    payload_length: int
    layers: list[ProtocolLayer] = field(default_factory=list)
    is_malformed: bool = False
    is_fragment: bool = False
    is_encrypted: bool = False
    decode_notes: list[str] = field(default_factory=list)

    # Indexed fields for fast display filter evaluation
    protocols: set[str] = field(default_factory=set)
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
    tcp_flags: set[str] = field(default_factory=set)
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmpv6_type: int | None = None
    icmpv6_code: int | None = None
    dns_qname: str | None = None
    arp_psrc: str | None = None
    arp_pdst: str | None = None

    @property
    def time_display(self) -> str:
        return f"{self.relative_time:.6f}"

    @property
    def timestamp_iso(self) -> str:
        return datetime.fromtimestamp(self.timestamp).strftime("%Y-%m-%d %H:%M:%S.%f")


class PacketBuffer:
    """Bounded ring buffer retaining up to `max_packets` most recent packets."""

    def __init__(self, max_packets: int = DEFAULT_MAX_PACKETS) -> None:
        self._max_packets = self._validate_limit(max_packets)
        self._records: deque[PacketRecord] = deque()
        self._by_number: dict[int, PacketRecord] = {}
        self.total_received: int = 0
        self.evicted_count: int = 0
        self.dropped_queue: int = 0
        self.first_timestamp: float | None = None

    @staticmethod
    def _validate_limit(limit: int) -> int:
        if limit < MIN_MAX_PACKETS or limit > MAX_MAX_PACKETS:
            raise ValueError(
                f"Retention limit must be between {MIN_MAX_PACKETS} and {MAX_MAX_PACKETS}."
            )
        return int(limit)

    @property
    def max_packets(self) -> int:
        return self._max_packets

    def set_max_packets(self, limit: int) -> int:
        """Update retention limit and evict oldest packets if necessary.

        Returns the number of packets evicted during resizing.
        """
        new_limit = self._validate_limit(limit)
        self._max_packets = new_limit
        evicted_now = 0
        while len(self._records) > self._max_packets:
            oldest = self._records.popleft()
            self._by_number.pop(oldest.number, None)
            self.evicted_count += 1
            evicted_now += 1
        return evicted_now

    def __len__(self) -> int:
        return len(self._records)

    def append(self, record: PacketRecord) -> PacketRecord:
        """Add a decoded packet record, assigning sequential number and relative time."""
        self.total_received += 1
        if self.first_timestamp is None:
            self.first_timestamp = record.timestamp
        record.number = self.total_received
        record.relative_time = max(0.0, record.timestamp - self.first_timestamp)

        if len(self._records) >= self._max_packets:
            oldest = self._records.popleft()
            self._by_number.pop(oldest.number, None)
            self.evicted_count += 1

        self._records.append(record)
        self._by_number[record.number] = record
        return record

    def extend(self, records: list[PacketRecord]) -> list[PacketRecord]:
        return [self.append(r) for r in records]

    def all_records(self) -> list[PacketRecord]:
        return list(self._records)

    def get_by_number(self, number: int) -> PacketRecord | None:
        return self._by_number.get(number)

    def clear(self) -> None:
        self._records.clear()
        self._by_number.clear()
        self.total_received = 0
        self.evicted_count = 0
        self.dropped_queue = 0
        self.first_timestamp = None
