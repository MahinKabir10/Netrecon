"""
utils.py — Shared helpers for NetRecon.
Handles IP validation, subnet parsing, TTL-based OS guessing, and
timing profiles so the rest of the codebase stays clean.
"""

import ipaddress
import socket
from dataclasses import dataclass, field
from typing import Optional


# ---------------------------------------------------------------------------
# Timing profiles
# ---------------------------------------------------------------------------

@dataclass
class SpeedProfile:
    name: str
    connect_timeout: float   # seconds per port connect attempt
    banner_timeout: float    # seconds waiting for banner data
    thread_count: int        # parallel workers
    inter_probe_delay: float # seconds between probes (0 = none)


SPEED_PROFILES: dict[str, SpeedProfile] = {
    "stealth": SpeedProfile(
        name="stealth",
        connect_timeout=2.0,
        banner_timeout=3.0,
        thread_count=10,
        inter_probe_delay=0.5,
    ),
    "normal": SpeedProfile(
        name="normal",
        connect_timeout=1.0,
        banner_timeout=2.0,
        thread_count=50,
        inter_probe_delay=0.0,
    ),
    "aggressive": SpeedProfile(
        name="aggressive",
        connect_timeout=0.3,
        banner_timeout=0.5,
        thread_count=150,
        inter_probe_delay=0.0,
    ),
}


# ---------------------------------------------------------------------------
# Scan result data classes
# ---------------------------------------------------------------------------

@dataclass
class PortResult:
    port: int
    state: str          # "open" | "closed" | "filtered"
    service: str = ""   # well-known service name
    banner: str = ""    # grabbed banner (first line)


@dataclass
class HostResult:
    ip: str
    hostname: str = ""
    is_alive: bool = False
    os_guess: str = "Unknown"
    ttl: Optional[int] = None
    open_ports: list[PortResult] = field(default_factory=list)


# ---------------------------------------------------------------------------
# IP / network helpers
# ---------------------------------------------------------------------------

def parse_target(target: str) -> list[str]:
    """Return a flat list of IP strings from a single IP or CIDR notation."""
    try:
        network = ipaddress.ip_network(target, strict=False)
        # For /32 just return the single host
        if network.num_addresses == 1:
            return [str(network.network_address)]
        # Skip network and broadcast addresses
        return [str(ip) for ip in network.hosts()]
    except ValueError:
        # Might be a hostname — resolve it
        try:
            resolved = socket.gethostbyname(target)
            return [resolved]
        except socket.gaierror:
            raise ValueError(f"Cannot parse target '{target}' as IP, CIDR, or hostname.")


def parse_port_range(port_str: str) -> list[int]:
    """
    Parse a port string into a sorted list of integers.
    Accepts: "80", "22,80,443", "1-1024", "22,80,8000-9000"
    """
    ports: set[int] = set()
    for part in port_str.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = part.split("-", 1)
            lo, hi = int(lo.strip()), int(hi.strip())
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535 and lo <= hi):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(lo, hi + 1))
        else:
            p = int(part)
            if not 1 <= p <= 65535:
                raise ValueError(f"Port out of range: {p}")
            ports.add(p)
    return sorted(ports)


def resolve_hostname(ip: str) -> str:
    """Reverse-resolve an IP to a hostname; return empty string on failure."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return ""


# ---------------------------------------------------------------------------
# TTL → OS fingerprint
# ---------------------------------------------------------------------------

# Initial TTL values typically set by various OS families.
# We guess based on the closest standard value below the observed TTL.
_TTL_MAP = [
    (64,  "Linux / Android / macOS"),
    (128, "Windows"),
    (255, "Cisco IOS / Solaris / FreeBSD"),
]


def guess_os_from_ttl(ttl: int) -> str:
    """Return a human-readable OS guess based on the observed TTL value."""
    if ttl <= 0:
        return "Unknown"
    # Each router hop decrements TTL by 1, so observed TTL <= initial TTL.
    for threshold, label in _TTL_MAP:
        if ttl <= threshold:
            return label
    return "Unknown (TTL > 255?)"


# ---------------------------------------------------------------------------
# Common ports reference
# ---------------------------------------------------------------------------

COMMON_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389,
    5900, 8080, 8443, 8888,
]

# Maps port number → well-known service name
SERVICE_NAMES: dict[int, str] = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    111:  "RPCBIND",
    135:  "MS-RPC",
    139:  "NetBIOS",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    993:  "IMAPS",
    995:  "POP3S",
    1723: "PPTP",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
}


def get_service_name(port: int) -> str:
    """Return well-known service name or attempt socket lookup as fallback."""
    if port in SERVICE_NAMES:
        return SERVICE_NAMES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return ""
