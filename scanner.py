"""
scanner.py — Core scanning engine for NetRecon.

Handles:
  - Host discovery via ICMP ping (scapy) with socket fallback
  - TCP port scanning with configurable threading
  - Banner grabbing on open ports
  - OS fingerprinting via TTL analysis
"""

import socket
import struct
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from queue import Queue
from typing import Callable, Optional

from utils import (
    SpeedProfile,
    HostResult,
    PortResult,
    resolve_hostname,
    guess_os_from_ttl,
    get_service_name,
)


# ---------------------------------------------------------------------------
# Scapy availability check (optional dependency)
# ---------------------------------------------------------------------------

try:
    from scapy.all import sr1, IP, ICMP, conf as scapy_conf
    scapy_conf.verb = 0          # suppress scapy output
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


# ---------------------------------------------------------------------------
# ICMP ping implementations
# ---------------------------------------------------------------------------

def _ping_with_scapy(ip: str, timeout: float) -> tuple[bool, Optional[int]]:
    """
    Send a single ICMP echo request via scapy.
    Returns (is_alive, ttl_or_None).
    """
    pkt = sr1(IP(dst=ip) / ICMP(), timeout=timeout, verbose=False)
    if pkt is None:
        return False, None
    ttl = pkt.ttl if hasattr(pkt, "ttl") else None
    return True, ttl


def _ping_with_socket(ip: str, timeout: float) -> tuple[bool, Optional[int]]:
    """
    Raw-socket ICMP fallback for when scapy is unavailable.
    Requires elevated privileges on most systems.
    Falls back to a TCP connection to port 80/443 as last resort.
    """
    # Build a minimal ICMP echo request packet manually
    ICMP_ECHO_REQUEST = 8
    header = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, 0, 1, 1)
    data = b"netrecon"
    checksum = _icmp_checksum(header + data)
    packet = struct.pack("bbHHh", ICMP_ECHO_REQUEST, 0, checksum, 1, 1) + data

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        sock.settimeout(timeout)
        sock.sendto(packet, (ip, 0))
        response, _ = sock.recvfrom(1024)
        sock.close()
        # TTL is at byte offset 8 in the IP header
        ttl = response[8] if len(response) > 8 else None
        return True, ttl
    except (PermissionError, OSError):
        # No raw socket permission — try TCP connect as liveness check
        return _tcp_liveness_check(ip, timeout)


def _tcp_liveness_check(ip: str, timeout: float) -> tuple[bool, Optional[int]]:
    """Last-resort host liveness check: attempt TCP connect to 80 or 443."""
    for port in (80, 443, 22):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            sock.close()
            if result == 0:
                return True, None
        except OSError:
            continue
    return False, None


def _icmp_checksum(data: bytes) -> int:
    """Compute Internet checksum for ICMP packet."""
    s = 0
    for i in range(0, len(data) - 1, 2):
        s += (data[i] << 8) + data[i + 1]
    if len(data) % 2:
        s += data[-1] << 8
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def ping_host(ip: str, timeout: float = 1.0) -> tuple[bool, Optional[int]]:
    """
    Ping a single host. Uses scapy if available, otherwise raw socket,
    otherwise TCP liveness check.
    Returns (is_alive, ttl_or_None).
    """
    if SCAPY_AVAILABLE:
        return _ping_with_scapy(ip, timeout)
    return _ping_with_socket(ip, timeout)


# ---------------------------------------------------------------------------
# Host discovery (subnet sweep)
# ---------------------------------------------------------------------------

def discover_hosts(
    ip_list: list[str],
    profile: SpeedProfile,
    progress_cb: Optional[Callable[[str, bool], None]] = None,
) -> list[HostResult]:
    """
    Ping-sweep a list of IPs in parallel.
    Calls progress_cb(ip, is_alive) for each result if provided.
    Returns a list of HostResult objects (alive hosts only).
    """
    alive: list[HostResult] = []
    lock = threading.Lock()

    def probe(ip: str) -> Optional[HostResult]:
        if profile.inter_probe_delay > 0:
            time.sleep(profile.inter_probe_delay)
        is_alive, ttl = ping_host(ip, timeout=profile.connect_timeout)
        if progress_cb:
            progress_cb(ip, is_alive)
        if not is_alive:
            return None
        hostname = resolve_hostname(ip)
        os_guess = guess_os_from_ttl(ttl) if ttl else "Unknown"
        return HostResult(ip=ip, hostname=hostname, is_alive=True, os_guess=os_guess, ttl=ttl)

    with ThreadPoolExecutor(max_workers=profile.thread_count) as executor:
        futures = {executor.submit(probe, ip): ip for ip in ip_list}
        for future in as_completed(futures):
            result = future.result()
            if result:
                with lock:
                    alive.append(result)

    # Sort results by IP for consistent output
    alive.sort(key=lambda h: [int(o) for o in h.ip.split(".")])
    return alive


# ---------------------------------------------------------------------------
# Port scanning
# ---------------------------------------------------------------------------

def _scan_port(
    ip: str,
    port: int,
    profile: SpeedProfile,
) -> PortResult:
    """
    Attempt a TCP connect to a single port.
    Returns a PortResult with state and banner.
    """
    if profile.inter_probe_delay > 0:
        time.sleep(profile.inter_probe_delay)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(profile.connect_timeout)

    try:
        result = sock.connect_ex((ip, port))
        if result != 0:
            sock.close()
            return PortResult(port=port, state="closed", service=get_service_name(port))

        # Port is open — attempt banner grab
        banner = _grab_banner(sock, port, profile.banner_timeout)
        sock.close()
        return PortResult(
            port=port,
            state="open",
            service=get_service_name(port),
            banner=banner,
        )

    except socket.timeout:
        sock.close()
        return PortResult(port=port, state="filtered", service=get_service_name(port))
    except OSError:
        sock.close()
        return PortResult(port=port, state="filtered", service=get_service_name(port))


def _grab_banner(sock: socket.socket, port: int, timeout: float) -> str:
    """
    Try to read a service banner from an already-connected socket.
    Sends an HTTP GET for web ports to trigger a response.
    Returns the first non-empty line, stripped of control chars.
    """
    sock.settimeout(timeout)
    try:
        # For HTTP-like ports, send a minimal request
        if port in (80, 8080, 8888, 8443, 443):
            sock.sendall(b"GET / HTTP/1.0\r\nHost: netrecon\r\n\r\n")
        # Some services (SSH, FTP, SMTP) send a banner immediately
        data = sock.recv(1024)
        if data:
            # Decode safely, take first line, strip control chars
            line = data.decode("utf-8", errors="replace").splitlines()[0]
            return line.strip()[:200]   # cap length
    except (socket.timeout, OSError):
        pass
    return ""


def scan_ports(
    host: HostResult,
    ports: list[int],
    profile: SpeedProfile,
    progress_cb: Optional[Callable[[int, str], None]] = None,
) -> HostResult:
    """
    Scan a list of ports on a single host using a thread pool.
    Updates host.open_ports in place and returns the host.
    progress_cb(port, state) is called for each completed probe.
    """
    lock = threading.Lock()

    def probe(port: int) -> PortResult:
        result = _scan_port(host.ip, port, profile)
        if progress_cb:
            progress_cb(port, result.state)
        return result

    with ThreadPoolExecutor(max_workers=profile.thread_count) as executor:
        futures = {executor.submit(probe, p): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result.state == "open":
                with lock:
                    host.open_ports.append(result)

    host.open_ports.sort(key=lambda p: p.port)
    return host


# ---------------------------------------------------------------------------
# Full scan orchestrator
# ---------------------------------------------------------------------------

def run_full_scan(
    ip_list: list[str],
    ports: list[int],
    profile: SpeedProfile,
    skip_discovery: bool = False,
    progress_cb: Optional[Callable[[str, str], None]] = None,
) -> list[HostResult]:
    """
    Run a complete scan: host discovery → port scan → return results.

    Args:
        ip_list:        IPs to scan.
        ports:          Port numbers to probe on alive hosts.
        profile:        Speed/timing profile.
        skip_discovery: If True, treat all IPs as alive (single-host mode).
        progress_cb:    Called with (event_type, message) for live updates.

    Returns list of HostResult (only alive hosts with ports populated).
    """
    def emit(event: str, msg: str):
        if progress_cb:
            progress_cb(event, msg)

    # --- Phase 1: Host discovery ---
    if skip_discovery:
        emit("info", "Skipping host discovery — scanning target directly.")
        hosts = []
        for ip in ip_list:
            hostname = resolve_hostname(ip)
            hosts.append(HostResult(ip=ip, hostname=hostname, is_alive=True))
    else:
        emit("phase", f"Starting host discovery on {len(ip_list)} address(es)...")

        def disc_cb(ip: str, alive: bool):
            status = "UP" if alive else "DOWN"
            emit("discovery", f"{ip}  [{status}]")

        hosts = discover_hosts(ip_list, profile, progress_cb=disc_cb)
        emit("phase", f"Discovery complete — {len(hosts)} host(s) alive.")

    if not hosts:
        emit("warn", "No alive hosts found. Exiting.")
        return []

    # --- Phase 2: Port scanning ---
    emit("phase", f"Starting port scan on {len(hosts)} host(s), {len(ports)} port(s) each...")

    for host in hosts:
        emit("host", f"Scanning {host.ip} ({host.hostname or 'no rDNS'})...")

        def port_cb(port: int, state: str, _host=host):
            if state == "open":
                emit("open", f"  {_host.ip}:{port}  OPEN")

        scan_ports(host, ports, profile, progress_cb=port_cb)
        emit("host_done", f"  {host.ip}  [{len(host.open_ports)} open port(s) found]")

    return hosts
