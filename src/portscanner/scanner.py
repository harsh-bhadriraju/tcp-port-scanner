"""Core scanning logic. This module does no printing, so it is easy to test."""
from __future__ import annotations

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

MAX_BANNER = 256


@dataclass(frozen=True)
class PortResult:
    port: int
    state: str  # open, closed, filtered or error
    service: str = ""
    banner: str = ""


def parse_ports(spec: str) -> list[int]:
    """Turn "22,80,8000-8010" into a sorted list of unique ports."""
    ports: set[int] = set()
    for part in spec.split(","):
        first, dash, last = part.strip().partition("-")
        try:
            start = int(first)
            end = int(last) if dash else start
        except ValueError:
            raise ValueError(f"invalid port or range: {part.strip()!r}") from None
        if not 1 <= start <= end <= 65535:
            raise ValueError(f"ports must be between 1 and 65535: {part.strip()!r}")
        ports.update(range(start, end + 1))
    return sorted(ports)


def resolve(host: str) -> str:
    """Return one IP address for a host name, preferring IPv4."""
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError) as exc:
        raise ValueError(f"cannot resolve host {host!r}") from exc
    infos.sort(key=lambda info: info[0] != socket.AF_INET)
    return str(infos[0][4][0])


def is_local_target(address: str) -> bool:
    """True for loopback, link-local and private lab addresses."""
    ip = ipaddress.ip_address(address.partition("%")[0])
    return ip.is_loopback or ip.is_private or ip.is_link_local


def service_name(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def identify(port: int, banner: str) -> str:
    """Prefer what the service says about itself over the usual port number."""
    if banner.startswith("SSH-"):
        return "ssh"
    if banner.startswith("HTTP/"):
        return "http"
    if banner.startswith("220") and "FTP" in banner.upper():
        return "ftp"
    if banner.startswith("220") and "SMTP" in banner.upper():
        return "smtp"
    return service_name(port)


def read_banner(sock: socket.socket, host: str) -> str:
    """Wait for a greeting. If there is none, send one harmless HTTP request."""
    data = b""
    try:
        data = sock.recv(MAX_BANNER)
    except OSError:
        try:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode("ascii", "replace"))
            data = sock.recv(MAX_BANNER)
        except OSError:
            return ""
    line = data.decode("utf-8", "replace").split("\n", 1)[0]
    # Banners are untrusted: control characters could change the terminal.
    return "".join(ch for ch in line if ch.isprintable()).strip()


def scan_port(address: str, port: int, timeout: float = 1.0, banner: bool = False) -> PortResult:
    try:
        with socket.create_connection((address, port), timeout=timeout) as sock:
            text = read_banner(sock, address) if banner else ""
            return PortResult(port, "open", identify(port, text), text)
    except ConnectionRefusedError:
        return PortResult(port, "closed")
    except TimeoutError:
        return PortResult(port, "filtered")
    except OSError as exc:
        return PortResult(port, "error", banner=exc.strerror or str(exc))


def scan(
    address: str, ports: list[int], timeout: float = 1.0, workers: int = 100, banner: bool = False
) -> list[PortResult]:
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(lambda port: scan_port(address, port, timeout, banner), ports))
