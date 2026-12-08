"""Live capture interface discovery, error classification, and bounded worker session.

Author: Rajesh Jillella
"""

from __future__ import annotations

from dataclasses import dataclass, field
import errno
import queue
import sys
import threading
import time
from typing import Callable

from scapy.config import conf
from scapy.interfaces import get_working_ifaces
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer

from .decoder import DLT_EN10MB, DLT_NULL, decode_scapy_packet
from .models import PacketRecord

DEFAULT_WORKER_QUEUE_SIZE = 2000
DEFAULT_BATCH_SIZE = 150


@dataclass(frozen=True, slots=True)
class CaptureInterface:
    """Normalized network interface entry for the interface selector."""

    device_id: str
    name: str
    description: str
    pcap_name: str
    network_name: str
    ips: tuple[str, ...]
    mac: str
    is_loopback: bool
    kind: str  # Loopback, Wi-Fi, Ethernet, Virtual, Other

    @property
    def display_label(self) -> str:
        ip_part = f" — {', '.join(self.ips[:2])}" if self.ips else ""
        if self.is_loopback:
            identity = self.pcap_name or self.device_id
            base = self.description or self.name or "Loopback"
            return f"[Loopback] {base} ({identity}){ip_part}"
        label = self.description or self.name or self.device_id
        if self.kind and self.kind not in label and self.kind != "Other":
            return f"[{self.kind}] {label}{ip_part}"
        return f"{label}{ip_part}"


@dataclass(frozen=True, slots=True)
class CaptureErrorInfo:
    """Structured classification for live capture startup/runtime failures."""

    category: str  # missing_provider | permission_denied | interface_or_filter | ambiguous
    title: str
    summary: str
    guidance: list[str] = field(default_factory=list)
    raw_error: str = ""
    npcap_url: str = "https://npcap.com/#download"
    diagnostic_cmd: str = "Get-Service npcap"


def is_capture_provider_available() -> tuple[bool, str]:
    """Check whether Scapy has a usable packet capture provider."""
    if sys.platform == "win32":
        use_pcap = bool(getattr(conf, "use_pcap", False))
        if not use_pcap:
            return False, "Scapy reports conf.use_pcap=False (Npcap/WinPcap DLLs not loaded)."
        return True, "Npcap/libpcap provider detected."
    return True, "Native packet capture socket/libpcap available."


def _classify_interface_kind(name: str, desc: str, pcap_name: str, ips: tuple[str, ...]) -> tuple[bool, str]:
    combined = f"{name} {desc} {pcap_name}".lower()
    is_loopback = (
        "npf_loopback" in combined
        or "loopback" in combined
        or name.lower() in ("lo", "lo0")
        or pcap_name.lower() in ("lo", "lo0")
        or ("127.0.0.1" in ips and ("loopback" in combined or name.lower().startswith("lo")))
    )
    if is_loopback:
        return True, "Loopback"
    if any(k in combined for k in ("wi-fi", "wifi", "wireless", "wlan", "802.11")):
        return False, "Wi-Fi"
    if any(k in combined for k in ("ethernet", "realtek", "intel(r)", "gigabit", "lan", "eth", "enp", "eno")):
        return False, "Ethernet"
    if any(k in combined for k in ("virtual", "vmware", "virtualbox", "hyper-v", "vethernet", "vpn", "tap", "tun", "wsl")):
        return False, "Virtual"
    return False, "Other"


def list_capture_interfaces() -> list[CaptureInterface]:
    """Enumerate available capture interfaces, placing Loopback, Wi-Fi, and Ethernet cleanly."""
    try:
        raw_ifaces = get_working_ifaces()
    except Exception:
        return []

    results: list[CaptureInterface] = []
    seen_ids: set[str] = set()

    for iface in raw_ifaces:
        name = str(getattr(iface, "name", "") or "")
        desc = str(getattr(iface, "description", "") or "")
        pcap_name = str(getattr(iface, "pcap_name", "") or "")
        network_name = str(getattr(iface, "network_name", "") or "")
        device_id = pcap_name or network_name or name
        if not device_id or device_id in seen_ids:
            continue
        seen_ids.add(device_id)

        raw_ips = getattr(iface, "ips", None) or []
        ips = tuple(str(ip) for ip in raw_ips if ip)
        mac = str(getattr(iface, "mac", "") or "")
        is_loopback, kind = _classify_interface_kind(name, desc, pcap_name or network_name, ips)

        # Also inspect Scapy interface flags (IFF_LOOPBACK == 0x1 on POSIX)
        flags = getattr(iface, "flags", 0) or 0
        try:
            if sys.platform != "win32" and (int(flags) & 0x1):
                is_loopback = True
                kind = "Loopback"
        except (TypeError, ValueError):
            pass

        results.append(
            CaptureInterface(
                device_id=device_id,
                name=name,
                description=desc,
                pcap_name=pcap_name,
                network_name=network_name,
                ips=ips,
                mac=mac,
                is_loopback=is_loopback,
                kind=kind,
            )
        )

    priority = {"Wi-Fi": 0, "Ethernet": 1, "Loopback": 2, "Virtual": 3, "Other": 4}
    results.sort(key=lambda item: (priority.get(item.kind, 9), item.display_label.lower()))
    return results


def classify_capture_error(
    exc: BaseException | str,
    *,
    provider_available: bool | None = None,
) -> CaptureErrorInfo:
    """Classify a live capture startup/runtime error without misattributing ambiguous errors."""
    if provider_available is None:
        provider_available, _ = is_capture_provider_available()

    if isinstance(exc, BaseException):
        raw_msg = f"{type(exc).__name__}: {exc}".strip()
        is_perm_exc = isinstance(exc, PermissionError) or getattr(exc, "errno", None) in (
            errno.EPERM,
            errno.EACCES,
        )
    else:
        raw_msg = str(exc).strip()
        is_perm_exc = False

    low = raw_msg.lower()

    # 1. Explicit missing capture provider signals
    missing_markers = (
        "no libpcap provider available",
        "wpcap.dll",
        "packet.dll",
        "npcap is not installed",
        "winpcap",
        "conf.use_pcap=false",
        "could not load wpcap",
    )
    if (provider_available is False and not is_perm_exc) or any(m in low for m in missing_markers):
        return CaptureErrorInfo(
            category="missing_provider",
            title="Packet Capture Provider Unavailable",
            summary=(
                "Live capture requires a packet capture driver (Npcap on Windows), which does not "
                "appear to be loaded."
            ),
            guidance=[
                "Install Npcap from https://npcap.com/#download (enable WinPcap API-compatible mode if prompted, and choose loopback support for local testing).",
                "Verify the Npcap service status in PowerShell using: Get-Service npcap",
                "Offline PCAP/PCAPNG viewing and the Run UDP Demo button remain usable without Npcap.",
            ],
            raw_error=raw_msg,
        )

    # 2. Explicit permission / Admin-only restriction signals
    perm_markers = (
        "permission denied",
        "access is denied",
        "operation not permitted",
        "you don't have permission to capture",
        "adminonly",
        "administrator",
        "elevated",
        "requires admin",
        "cap_net_raw",
    )
    if is_perm_exc or any(m in low for m in perm_markers):
        return CaptureErrorInfo(
            category="permission_denied",
            title="Capture Permission Restricted",
            summary=(
                "The capture provider blocked access to the selected interface under normal user privileges."
            ),
            guidance=[
                "If Npcap was installed with 'Restrict Npcap driver access to Administrators only', reopen CodeAlpha Packet Analyzer as Administrator (right-click CodeAlphaPacketAnalyzer.exe and select 'Run as administrator').",
                "Alternatively, check your Npcap service configuration in PowerShell with: Get-Service npcap",
                "Keep the app at normal user privilege for offline PCAP analysis when live capture is not needed.",
            ],
            raw_error=raw_msg,
        )

    # 3. Interface or BPF filter error signals
    iface_filter_markers = (
        "no such device",
        "error opening adapter",
        "syntax error",
        "can't parse filter",
        "filter expression",
        "bpf",
        "interface is down",
        "network is down",
        "unknown interface",
        "cannot find the device",
        "not found",
    )
    if any(m in low for m in iface_filter_markers):
        return CaptureErrorInfo(
            category="interface_or_filter",
            title="Interface or Capture Filter Error",
            summary=(
                "Live capture could not start on the selected interface or with the provided BPF capture filter."
            ),
            guidance=[
                "Click Refresh to reload available network interfaces and confirm the selected adapter is active.",
                "Verify the Capture Filter uses valid BPF syntax (for example: 'udp port 54321' or leave empty).",
                "If you are testing the UDP demo, select the Loopback adapter before starting capture.",
            ],
            raw_error=raw_msg,
        )

    # 4. Ambiguous error — never claim driver is missing based on an ambiguous error
    return CaptureErrorInfo(
        category="ambiguous",
        title="Live Capture Could Not Start",
        summary=(
            "Live capture failed with an error that does not conclusively identify whether the issue "
            "is the interface, capture filter, permissions, or capture driver."
        ),
        guidance=[
            "Review the diagnostic details below before changing system drivers.",
            "Click Refresh and confirm the chosen interface and BPF capture filter are valid.",
            "On Windows PowerShell, check whether Npcap is installed and running: Get-Service npcap",
            "If Npcap is not installed yet, download it from https://npcap.com/#download (or try running as Administrator if Npcap is restricted to admins).",
        ],
        raw_error=raw_msg,
    )


class BoundedCaptureQueue:
    """Thread-safe bounded queue between Scapy packet callback and decoder/GUI consumer."""

    def __init__(self, maxsize: int = DEFAULT_WORKER_QUEUE_SIZE) -> None:
        if maxsize < 1:
            raise ValueError("Queue maxsize must be >= 1")
        self._queue: queue.Queue[tuple[bytes, float, int | None, int | None]] = queue.Queue(maxsize=maxsize)
        self._lock = threading.Lock()
        self._dropped_count = 0

    @property
    def maxsize(self) -> int:
        return self._queue.maxsize

    @property
    def dropped_count(self) -> int:
        with self._lock:
            return self._dropped_count

    def qsize(self) -> int:
        return self._queue.qsize()

    def push_nowait(self, raw_bytes: bytes, timestamp: float, wirelen: int | None, linktype: int | None) -> bool:
        try:
            self._queue.put_nowait((raw_bytes, timestamp, wirelen, linktype))
            return True
        except queue.Full:
            with self._lock:
                self._dropped_count += 1
            return False

    def drain_batch(self, max_items: int = DEFAULT_BATCH_SIZE) -> list[tuple[bytes, float, int | None, int | None]]:
        items: list[tuple[bytes, float, int | None, int | None]] = []
        for _ in range(max_items):
            try:
                items.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return items

    def reset_stats(self) -> None:
        with self._lock:
            self._dropped_count = 0
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break


def _infer_linktype_for_interface(interface_id: str, pkt: Packet) -> int:
    low = interface_id.lower()
    if "npf_loopback" in low or low in ("lo", "lo0") or "loopback" in low:
        # On Windows Npcap Loopback, Scapy uses DLT_NULL (0) or Ethernet (1) depending on packet type
        if pkt.haslayer("Ether"):
            return DLT_EN10MB
        if pkt.haslayer("Loopback"):
            return DLT_NULL
    if pkt.haslayer("Ether"):
        return DLT_EN10MB
    if pkt.haslayer("Loopback"):
        return DLT_NULL
    return DLT_EN10MB


class CaptureWorkerSession:
    """Manages Scapy AsyncSniffer and bounded queue decoding off the UI thread."""

    def __init__(
        self,
        *,
        interface_id: str,
        capture_filter: str = "",
        queue_maxsize: int = DEFAULT_WORKER_QUEUE_SIZE,
        batch_size: int = DEFAULT_BATCH_SIZE,
        on_batch: Callable[[list[PacketRecord], int], None] | None = None,
        on_error: Callable[[CaptureErrorInfo], None] | None = None,
        on_stopped: Callable[[], None] | None = None,
    ) -> None:
        self.interface_id = interface_id
        self.capture_filter = capture_filter.strip()
        self.batch_size = batch_size
        self.on_batch = on_batch
        self.on_error = on_error
        self.on_stopped = on_stopped

        self.packet_queue = BoundedCaptureQueue(maxsize=queue_maxsize)
        self._stop_event = threading.Event()
        self._sniffer: AsyncSniffer | None = None
        self._consumer_thread: threading.Thread | None = None
        self._last_reported_dropped = 0
        self._running = False

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self) -> None:
        if self._running:
            return
        provider_ok, provider_msg = is_capture_provider_available()
        if not provider_ok:
            raise RuntimeError(provider_msg)

        self._stop_event.clear()
        self._last_reported_dropped = 0
        self.packet_queue.reset_stats()

        sniffer_kwargs: dict[str, object] = {
            "iface": self.interface_id,
            "prn": self._handle_scapy_packet,
            "store": False,
        }
        if self.capture_filter:
            sniffer_kwargs["filter"] = self.capture_filter

        sniffer = AsyncSniffer(**sniffer_kwargs)
        sniffer.start()
        # Give AsyncSniffer a brief moment to detect immediate startup exceptions
        time.sleep(0.05)
        if getattr(sniffer, "exception", None) is not None:
            raise sniffer.exception  # type: ignore[misc]

        self._sniffer = sniffer
        self._running = True
        self._consumer_thread = threading.Thread(
            target=self._consume_loop,
            name="CodeAlphaPacketDecoder",
            daemon=True,
        )
        self._consumer_thread.start()

    def _handle_scapy_packet(self, pkt: Packet) -> None:
        if self._stop_event.is_set():
            return
        try:
            raw = bytes(pkt)
            ts = float(getattr(pkt, "time", time.time()))
            wlen = getattr(pkt, "wirelen", None)
            wlen_int = int(wlen) if wlen is not None else None
            lt = _infer_linktype_for_interface(self.interface_id, pkt)
            # Fast-path: pass bytes + metadata through bounded queue; decode in consumer thread
            self.packet_queue.push_nowait(raw, ts, wlen_int, lt)
        except Exception:
            # Never crash Scapy's capture loop on a malformed frame
            pass

    def _consume_loop(self) -> None:
        from .decoder import decode_raw_packet

        try:
            while not self._stop_event.is_set():
                # Check if AsyncSniffer died asynchronously
                if self._sniffer is not None and getattr(self._sniffer, "exception", None) is not None:
                    err_info = classify_capture_error(self._sniffer.exception)  # type: ignore[arg-type]
                    if self.on_error:
                        self.on_error(err_info)
                    break

                raw_items = self.packet_queue.drain_batch(self.batch_size)
                current_dropped = self.packet_queue.dropped_count
                dropped_delta = max(0, current_dropped - self._last_reported_dropped)
                self._last_reported_dropped = current_dropped

                if raw_items:
                    decoded: list[PacketRecord] = []
                    for raw_bytes, ts, wlen, lt in raw_items:
                        decoded.append(
                            decode_raw_packet(
                                raw_bytes,
                                timestamp=ts,
                                wire_length=wlen,
                                linktype=lt if lt is not None else DLT_EN10MB,
                            )
                        )
                    if self.on_batch:
                        self.on_batch(decoded, dropped_delta)
                elif dropped_delta > 0 and self.on_batch:
                    self.on_batch([], dropped_delta)
                else:
                    time.sleep(0.03)
        finally:
            self._running = False
            if self.on_stopped:
                self.on_stopped()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        sniffer = self._sniffer
        self._sniffer = None
        if sniffer is not None:
            try:
                if getattr(sniffer, "running", False):
                    sniffer.stop(join=True)
            except Exception:
                pass

        if self._consumer_thread is not None and self._consumer_thread.is_alive():
            self._consumer_thread.join(timeout=timeout)
        self._consumer_thread = None
        self._running = False
