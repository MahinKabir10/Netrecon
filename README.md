# NetRecon — Network Reconnaissance & Port Scanner

> A Python CLI tool for authorised network reconnaissance, host discovery, and port scanning.
> I built it to learn how network reconnaissance works, and I run it on my own lab network.

---

## ⚠️ Ethical Use Disclaimer

**This tool is for authorised security testing and educational purposes only.**

- Only scan networks and systems you own or have **explicit written permission** to test.
- In Australia, unauthorised access to restricted computer data is an offence under **Part 10.7 of the Criminal Code Act 1995 (Cth)**. Other countries have similar laws, such as the US **Computer Fraud and Abuse Act** and the UK **Computer Misuse Act**.
- The author assumes no liability for misuse. Use responsibly.

---

## Features

| Feature | Details |
|---|---|
| Host Discovery | ICMP ping sweep across subnets (scapy or raw socket) |
| Port Scanning | TCP connect scan with configurable port ranges |
| Banner Grabbing | Reads service banners from open ports |
| OS Fingerprinting | TTL-based heuristic OS detection |
| Speed Profiles | `stealth` / `normal` / `aggressive` |
| Output Formats | Colour terminal (rich), HTML report, JSON export |
| Threading | Configurable worker pool for fast parallel scanning |

---

## Installation

```bash
# Clone the repository
git clone https://github.com/MahinKabir10/Netrecon.git
cd Netrecon

# Create a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

> **Note:** Host discovery uses raw ICMP sockets, which require elevated privileges.
> Run with `sudo` on Linux/macOS or as Administrator on Windows, or it will fall back to TCP liveness checks.

---

## Usage

### Basic syntax

```
python main.py -t <TARGET> [options]
```

### Arguments

| Argument | Description |
|---|---|
| `-t`, `--target` | Target IP, hostname, or CIDR subnet (required) |
| `-p`, `--ports` | Ports to scan: `80`, `1-1000`, or `22,80,443` |
| `--common-ports` | Scan the 22 most common ports (default) |
| `--discover` | Ping sweep only — no port scanning |
| `--speed` | `stealth` / `normal` / `aggressive` (default: `normal`) |
| `--threads N` | Override thread count from the speed profile |
| `--output NAME` | Write `NAME.html` and `NAME.json` reports |
| `--no-banner` | Suppress the startup banner |

---

## Examples

**Scan a single host with common ports:**
```bash
python main.py -t 192.168.1.1 --common-ports
```

**Scan a port range and save a report:**
```bash
python main.py -t 192.168.1.1 -p 1-1000 --speed normal --output reports/host1
```

**Subnet host discovery (ping sweep):**
```bash
python main.py -t 192.168.1.0/24 --discover
```

**Aggressive full-range scan:**
```bash
python main.py -t 10.0.0.5 -p 1-65535 --speed aggressive --output full_scan
```

**Stealth scan specific ports:**
```bash
python main.py -t 10.0.0.1 -p 22,80,443,3306,3389 --speed stealth --output stealth_report
```

**Scan a hostname:**
```bash
python main.py -t scanme.nmap.org -p 1-1024 --output scanme_results
```

---

## Speed Profiles

| Profile | Timeout | Banner Wait | Threads | Delay |
|---|---|---|---|---|
| `stealth` | 2.0s | 3.0s | 10 | 0.5s between probes |
| `normal` | 1.0s | 2.0s | 50 | none |
| `aggressive` | 0.3s | 0.5s | 150 | none |

Use `stealth` to minimise network noise; use `aggressive` for speed on trusted networks.

---

## Output

### Terminal

Rich colour-coded output with a summary table and per-host open port detail.

```
● 192.168.1.1  [UP]
  192.168.1.1:22  OPEN
  192.168.1.1:80  OPEN

┌─────────────────────────────────────────────────────┐
│              Scan Results Summary                    │
├────────────────┬──────────┬─────────────┬───────────┤
│ IP Address     │ Hostname │ OS Guess    │ Open Ports│
├────────────────┼──────────┼─────────────┼───────────┤
│ 192.168.1.1   │ router   │ Linux/macOS │ 2         │
└────────────────┴──────────┴─────────────┴───────────┘
```

### HTML Report

A dark-themed GitHub-style HTML report with:
- Summary statistics cards
- Per-host tables with port, state, service, and banner columns
- Embedded disclaimer

`report.html` and `report.json` in this repo are a sample scan of my own machine (127.0.0.1).

### JSON Export

Machine-readable JSON for piping into other tools or automation:

```json
{
  "scan_time": "2024-01-15T14:32:00",
  "host_count": 1,
  "hosts": [
    {
      "ip": "192.168.1.1",
      "hostname": "router.local",
      "os_guess": "Linux / Android / macOS",
      "ttl": 64,
      "open_ports": [
        { "port": 22, "state": "open", "service": "SSH", "banner": "SSH-2.0-OpenSSH_8.9" },
        { "port": 80, "state": "open", "service": "HTTP", "banner": "HTTP/1.0 200 OK" }
      ]
    }
  ]
}
```

---

## Project Structure

```
netrecon/
├── main.py          # CLI entry point (argparse + rich UI)
├── scanner.py       # Core scanning logic (discovery, port scan, banners)
├── reporter.py      # HTML + JSON report generation
├── utils.py         # Helpers: IP parsing, TTL fingerprinting, data classes
├── requirements.txt # Python dependencies
└── README.md        # This file
```

---

## How It Works

1. **Host Discovery** — Sends ICMP echo requests using scapy (or a raw socket fallback). Measures TTL for OS guessing.
2. **Port Scanning** — TCP `connect()` scan. It needs no raw sockets, unlike a SYN scan, but every connection shows up in the target's logs.
3. **Banner Grabbing** — On confirmed open ports, sends an HTTP `GET` (for web ports) or reads immediately (for banner-on-connect services like SSH, FTP, SMTP).
4. **OS Fingerprinting** — Compares observed TTL against known initial TTL values: ≤64 → Linux/macOS, ≤128 → Windows, ≤255 → Cisco/Solaris.
5. **Reporting** — Generates a self-contained HTML report and a structured JSON file for programmatic use.

---

## Limitations & Known Behaviour

- TCP `connect()` scan will appear in server logs. Use `stealth` profile to reduce noise.
- Raw ICMP requires elevated privileges. Without them, discovery falls back to TCP liveness checks on ports 80/443/22.
- OS fingerprinting is heuristic only — VPNs, proxies, and TTL manipulation will skew results.
- Does not perform UDP scanning.

---

## Dependencies

| Package | Purpose |
|---|---|
| `rich` | Colour terminal output and tables |
| `scapy` | ICMP host discovery (optional, falls back to raw socket) |

---

## Legal

This software is provided for **educational and authorised penetration testing purposes only**.
The author is not responsible for any illegal use. Always obtain written authorisation before scanning.

---

*Built with Python 3.10+ by Md Mahin Kabir · [github.com/MahinKabir10](https://github.com/MahinKabir10)*
