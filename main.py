#!/usr/bin/env python3
"""
main.py — NetRecon CLI entry point.

Usage examples:
  python main.py -t 192.168.1.1 -p 1-1000 --speed normal --output report
  python main.py -t 192.168.1.0/24 --discover
  python main.py -t 10.0.0.1 -p 22,80,443,3306,3389 --speed aggressive
  python main.py -t scanme.nmap.org --common-ports --output results/scanme
"""

import argparse
import sys
import time
from datetime import datetime

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich import box
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn

from scanner import run_full_scan
from reporter import export_all
from utils import (
    parse_target,
    parse_port_range,
    COMMON_PORTS,
    SPEED_PROFILES,
    HostResult,
)

console = Console(highlight=False)


# ---------------------------------------------------------------------------
# Banner
# ---------------------------------------------------------------------------

BANNER = r"""
  _   _      _   ____
 | \ | | ___| |_|  _ \ ___  ___ ___  _ __
 |  \| |/ _ \ __| |_) / _ \/ __/ _ \| '_ \
 | |\  |  __/ |_|  _ <  __/ (_| (_) | | | |
 |_| \_|\___|\__|_| \_\___|\___\___/|_| |_|

  Network Reconnaissance Tool  v1.0.0
"""

DISCLAIMER = (
    "[bold yellow]ETHICAL USE ONLY:[/bold yellow] "
    "Only scan systems you own or have [bold]explicit written permission[/bold] to test. "
    "Unauthorised scanning may violate the Computer Fraud and Abuse Act (CFAA), "
    "the Computer Misuse Act, and equivalent laws worldwide."
)


def print_banner():
    console.print(f"[bold cyan]{BANNER}[/bold cyan]")
    console.print(Panel(DISCLAIMER, border_style="yellow", expand=False))
    console.print()


# ---------------------------------------------------------------------------
# CLI argument parsing
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netrecon",
        description="NetRecon — Network Reconnaissance & Port Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  Scan a single host (common ports):
    python main.py -t 192.168.1.1 --common-ports

  Scan a custom port range:
    python main.py -t 192.168.1.1 -p 1-1000 --speed normal --output report

  Subnet host discovery only:
    python main.py -t 192.168.1.0/24 --discover

  Aggressive scan with JSON/HTML output:
    python main.py -t 10.0.0.5 -p 1-65535 --speed aggressive --output full_scan
        """,
    )

    # Target
    parser.add_argument(
        "-t", "--target",
        required=True,
        metavar="TARGET",
        help="Target IP, hostname, or CIDR subnet (e.g. 192.168.1.0/24)",
    )

    # Port selection
    port_group = parser.add_mutually_exclusive_group()
    port_group.add_argument(
        "-p", "--ports",
        metavar="PORTS",
        help="Port(s) to scan: single (80), range (1-1000), or list (22,80,443)",
    )
    port_group.add_argument(
        "--common-ports",
        action="store_true",
        help="Scan the most common 22 ports (default when no -p is given)",
    )

    # Mode
    parser.add_argument(
        "--discover",
        action="store_true",
        help="Host discovery (ping sweep) only — skip port scanning",
    )

    # Speed
    parser.add_argument(
        "--speed",
        choices=["stealth", "normal", "aggressive"],
        default="normal",
        metavar="SPEED",
        help="Scan speed: stealth | normal | aggressive  (default: normal)",
    )

    # Threads override
    parser.add_argument(
        "--threads",
        type=int,
        default=None,
        metavar="N",
        help="Override thread count (default set by --speed profile)",
    )

    # Output
    parser.add_argument(
        "--output",
        metavar="BASENAME",
        help="Base name for output files (produces BASENAME.html and BASENAME.json)",
    )

    # Misc
    parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the startup banner",
    )

    return parser


# ---------------------------------------------------------------------------
# Progress callback → rich console output
# ---------------------------------------------------------------------------

def make_progress_callback():
    """Return a callback that pretty-prints scan events to the console."""
    def cb(event: str, message: str):
        if event == "phase":
            console.print(f"\n[bold white]>>[/bold white] [bold]{message}[/bold]")
        elif event == "discovery":
            if "UP" in message:
                console.print(f"  [green]+[/green] {message}")
            # DOWN hosts are noisy — only show UP hosts
        elif event == "host":
            console.print(f"\n[cyan]{message}[/cyan]")
        elif event == "open":
            console.print(f"  [bold green]{message}[/bold green]")
        elif event == "host_done":
            console.print(f"  [dim]{message}[/dim]")
        elif event == "warn":
            console.print(f"[yellow][!] {message}[/yellow]")
        elif event == "info":
            console.print(f"[dim]{message}[/dim]")
    return cb


# ---------------------------------------------------------------------------
# Results summary table
# ---------------------------------------------------------------------------

def print_results_table(hosts: list[HostResult]):
    console.print()
    table = Table(
        title="[bold]Scan Results Summary[/bold]",
        box=box.ROUNDED,
        border_style="bright_blue",
        show_lines=True,
    )

    table.add_column("IP Address",   style="cyan",        no_wrap=True)
    table.add_column("Hostname",     style="dim",         no_wrap=True)
    table.add_column("OS Guess",     style="yellow")
    table.add_column("Open Ports",   style="green",       justify="right")
    table.add_column("Services",     style="white")

    for host in hosts:
        open_count = len(host.open_ports)
        services = ", ".join(
            f"{p.port}/{p.service}" if p.service else str(p.port)
            for p in host.open_ports[:8]     # cap display at 8
        )
        if len(host.open_ports) > 8:
            services += f"  (+{len(host.open_ports) - 8} more)"

        table.add_row(
            host.ip,
            host.hostname or "-",
            host.os_guess,
            str(open_count) if open_count else "[dim]0[/dim]",
            services or "[dim]none[/dim]",
        )

    console.print(table)

    # Per-host open port detail
    for host in hosts:
        if not host.open_ports:
            continue
        detail = Table(
            title=f"[bold cyan]{host.ip}[/bold cyan] — open port detail",
            box=box.SIMPLE_HEAVY,
            border_style="dim",
        )
        detail.add_column("Port",    style="green",  no_wrap=True, width=7)
        detail.add_column("Service", style="white",  no_wrap=True, width=12)
        detail.add_column("Banner",  style="dim")

        for p in host.open_ports:
            detail.add_row(
                str(p.port),
                p.service or "unknown",
                p.banner or "-",
            )
        console.print(detail)


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = build_parser()
    args = parser.parse_args()

    if not args.no_banner:
        print_banner()

    # --- Resolve targets ---
    try:
        ip_list = parse_target(args.target)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/bold red] {exc}")
        sys.exit(1)

    is_subnet = len(ip_list) > 1

    # --- Resolve ports ---
    if args.discover:
        ports = []   # discovery-only, no port scanning
    elif args.ports:
        try:
            ports = parse_port_range(args.ports)
        except ValueError as exc:
            console.print(f"[bold red]Invalid port specification:[/bold red] {exc}")
            sys.exit(1)
    else:
        # Default: common ports
        ports = COMMON_PORTS
        console.print("[dim]No ports specified - using common ports list.[/dim]")

    # --- Speed profile ---
    profile = SPEED_PROFILES[args.speed]
    if args.threads:
        profile.thread_count = args.threads   # user override

    # --- Print scan config ---
    config_lines = [
        f"  Target   : [cyan]{args.target}[/cyan]  ({len(ip_list)} address(es))",
        f"  Speed    : [yellow]{args.speed}[/yellow]  "
        f"(threads={profile.thread_count}, timeout={profile.connect_timeout}s)",
    ]
    if ports:
        config_lines.append(f"  Ports    : [green]{len(ports)} port(s)[/green]")
    if args.discover:
        config_lines.append("  Mode     : [magenta]Host discovery only[/magenta]")

    console.print(Panel(
        "\n".join(config_lines),
        title="[bold]Scan Configuration[/bold]",
        border_style="bright_blue",
        expand=False,
    ))

    # --- Run scan ---
    start_time = time.time()
    cb = make_progress_callback()

    try:
        hosts = run_full_scan(
            ip_list=ip_list,
            ports=ports,
            profile=profile,
            skip_discovery=(not is_subnet),   # single host → skip ping
            progress_cb=cb,
        )
    except KeyboardInterrupt:
        console.print("\n[yellow]Scan interrupted by user.[/yellow]")
        sys.exit(0)

    elapsed = time.time() - start_time

    # --- Print results ---
    if hosts:
        print_results_table(hosts)
    else:
        console.print("\n[yellow]No alive hosts found.[/yellow]")

    console.print(f"\n[dim]Scan completed in {elapsed:.1f}s[/dim]")

    # --- Export reports ---
    if args.output and hosts:
        meta = {
            "targets": args.target,
            "speed": args.speed,
            "ports_scanned": len(ports),
            "hosts_scanned": len(ip_list),
        }
        try:
            paths = export_all(hosts, args.output, meta=meta)
            console.print(
                Panel(
                    f"[green]HTML report:[/green]  {paths['html']}\n"
                    f"[green]JSON export:[/green]  {paths['json']}",
                    title="[bold]Reports Saved[/bold]",
                    border_style="green",
                    expand=False,
                )
            )
        except OSError as exc:
            console.print(f"[bold red]Failed to write report:[/bold red] {exc}")
    elif args.output and not hosts:
        console.print("[yellow]No results to export.[/yellow]")


if __name__ == "__main__":
    main()
