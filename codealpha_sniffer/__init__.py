"""CodeAlpha Packet Analyzer package.

Author: Rajesh Jillella
CodeAlpha Cyber Security Internship - Task 1
"""

from __future__ import annotations

import sys

__app_name__ = "CodeAlpha Packet Analyzer"
__version__ = "1.0.0"
__author__ = "Rajesh Jillella"


def _apply_scapy_linux_compat() -> None:
    """Guard against restricted Linux container netlink responses missing IPv6 scope."""
    if not sys.platform.startswith("linux"):
        return
    try:
        import scapy.arch as scapy_arch

        orig_read_routes6 = getattr(scapy_arch, "read_routes6", None)
        if callable(orig_read_routes6):
            def _safe_read_routes6():  # type: ignore[no-untyped-def]
                try:
                    return orig_read_routes6()
                except KeyError:
                    return []

            scapy_arch.read_routes6 = _safe_read_routes6
    except Exception:
        pass


_apply_scapy_linux_compat()
