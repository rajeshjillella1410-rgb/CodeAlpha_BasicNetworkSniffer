"""Loopback UDP demo exchanging two datagrams on 127.0.0.1:54321.

Author: Rajesh Jillella
"""

from __future__ import annotations

from dataclasses import dataclass
import errno
import socket
import threading
import time


DEMO_HOST = "127.0.0.1"
DEMO_SERVER_PORT = 54321
DEMO_REQUEST_PAYLOAD = b"hello CodeAlpha"
DEMO_REPLY_PAYLOAD = b"ack CodeAlpha"


class UdpDemoError(RuntimeError):
    """Raised when the UDP loopback demo cannot bind or complete the exchange."""


@dataclass(frozen=True, slots=True)
class UdpDemoResult:
    """Details of a completed UDP loopback demo exchange."""

    host: str
    server_port: int
    client_port: int
    request_payload: str
    reply_payload: str
    duration_ms: float


def run_udp_demo(
    *,
    host: str = DEMO_HOST,
    server_port: int = DEMO_SERVER_PORT,
    timeout: float = 1.0,
) -> UdpDemoResult:
    """Exchange two UDP datagrams on 127.0.0.1 using server port 54321 and dynamic client port."""
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    client_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server_sock.settimeout(timeout)
    client_sock.settimeout(timeout)

    server_errors: list[BaseException] = []
    server_ready = threading.Event()
    received_info: dict[str, object] = {}

    try:
        try:
            server_sock.bind((host, server_port))
        except OSError as exc:
            in_use_errnos = {errno.EADDRINUSE, 10048}  # POSIX EADDRINUSE / Windows WSAEADDRINUSE
            if exc.errno in in_use_errnos or "already in use" in str(exc).lower():
                raise UdpDemoError(
                    f"UDP port {server_port} on {host} is already in use. "
                    "Close the conflicting process and try the demo again."
                ) from exc
            raise UdpDemoError(f"Could not bind UDP demo server on {host}:{server_port}: {exc}") from exc

        client_sock.bind((host, 0))
        client_port = int(client_sock.getsockname()[1])

        def _server_loop() -> None:
            server_ready.set()
            try:
                data, peer = server_sock.recvfrom(2048)
                received_info["request"] = data
                received_info["peer"] = peer
                server_sock.sendto(DEMO_REPLY_PAYLOAD, peer)
            except BaseException as exc:
                server_errors.append(exc)

        server_thread = threading.Thread(target=_server_loop, name="CodeAlphaUdpDemoServer", daemon=True)
        server_thread.start()
        server_ready.wait(timeout=timeout)

        start = time.perf_counter()
        client_sock.sendto(DEMO_REQUEST_PAYLOAD, (host, server_port))
        reply_data, reply_peer = client_sock.recvfrom(2048)
        elapsed_ms = (time.perf_counter() - start) * 1000.0

        server_thread.join(timeout=timeout)
        if server_errors:
            raise UdpDemoError(f"UDP demo server error: {server_errors[0]}")

        if reply_peer[1] != server_port:
            raise UdpDemoError(f"Unexpected reply source port {reply_peer[1]} (expected {server_port})")

        return UdpDemoResult(
            host=host,
            server_port=server_port,
            client_port=client_port,
            request_payload=received_info.get("request", DEMO_REQUEST_PAYLOAD).decode("utf-8", errors="replace")
            if isinstance(received_info.get("request"), bytes)
            else DEMO_REQUEST_PAYLOAD.decode("utf-8"),
            reply_payload=reply_data.decode("utf-8", errors="replace"),
            duration_ms=elapsed_ms,
        )
    except UdpDemoError:
        raise
    except socket.timeout as exc:
        raise UdpDemoError(
            f"UDP demo timed out after {timeout:.1f}s waiting for loopback datagrams on {host}:{server_port}."
        ) from exc
    except OSError as exc:
        raise UdpDemoError(f"UDP demo socket error: {exc}") from exc
    finally:
        server_sock.close()
        client_sock.close()
