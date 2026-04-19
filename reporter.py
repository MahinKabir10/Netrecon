"""
reporter.py — Report generation for NetRecon.

Produces:
  - HTML report with colour-coded table and scan metadata
  - JSON export for programmatic consumption
"""

import json
import os
from datetime import datetime
from typing import Optional

from utils import HostResult


# ---------------------------------------------------------------------------
# JSON export
# ---------------------------------------------------------------------------

def export_json(
    hosts: list[HostResult],
    output_path: str,
    meta: Optional[dict] = None,
) -> str:
    """
    Serialise scan results to a JSON file.
    Returns the absolute path of the written file.
    """
    data = {
        "meta": meta or {},
        "scan_time": datetime.now().isoformat(),
        "host_count": len(hosts),
        "hosts": [],
    }

    for host in hosts:
        data["hosts"].append({
            "ip": host.ip,
            "hostname": host.hostname,
            "is_alive": host.is_alive,
            "os_guess": host.os_guess,
            "ttl": host.ttl,
            "open_port_count": len(host.open_ports),
            "open_ports": [
                {
                    "port": p.port,
                    "state": p.state,
                    "service": p.service,
                    "banner": p.banner,
                }
                for p in host.open_ports
            ],
        })

    path = _ensure_extension(output_path, ".json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    return os.path.abspath(path)


# ---------------------------------------------------------------------------
# HTML export
# ---------------------------------------------------------------------------

_HTML_TEMPLATE = """\
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>NetRecon Report — {scan_date}</title>
  <style>
    :root {{
      --bg:        #0d1117;
      --card:      #161b22;
      --border:    #30363d;
      --accent:    #58a6ff;
      --green:     #3fb950;
      --red:       #f85149;
      --yellow:    #d29922;
      --muted:     #8b949e;
      --text:      #c9d1d9;
      --heading:   #e6edf3;
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      background: var(--bg);
      color: var(--text);
      font-family: 'Segoe UI', 'Helvetica Neue', sans-serif;
      padding: 2rem;
    }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }}
    header h1 {{
      font-size: 1.8rem;
      color: var(--accent);
      letter-spacing: 0.05em;
    }}
    header .meta {{
      color: var(--muted);
      font-size: 0.85rem;
      margin-top: 0.4rem;
    }}
    .summary-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 1rem;
      margin-bottom: 2rem;
    }}
    .stat-card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 1rem;
      text-align: center;
    }}
    .stat-card .value {{
      font-size: 2rem;
      font-weight: bold;
      color: var(--accent);
    }}
    .stat-card .label {{
      font-size: 0.75rem;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.08em;
      margin-top: 0.25rem;
    }}
    .host-card {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 1.5rem;
      overflow: hidden;
    }}
    .host-header {{
      display: flex;
      align-items: center;
      gap: 0.75rem;
      padding: 0.9rem 1.2rem;
      background: #1c2128;
      border-bottom: 1px solid var(--border);
    }}
    .host-header .ip {{
      font-size: 1.05rem;
      font-weight: 600;
      color: var(--heading);
    }}
    .host-header .hostname {{
      color: var(--muted);
      font-size: 0.85rem;
    }}
    .host-header .os-badge {{
      margin-left: auto;
      background: #21262d;
      border: 1px solid var(--border);
      border-radius: 4px;
      padding: 0.2rem 0.6rem;
      font-size: 0.75rem;
      color: var(--yellow);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 0.88rem;
    }}
    th {{
      background: #1c2128;
      color: var(--muted);
      text-transform: uppercase;
      font-size: 0.72rem;
      letter-spacing: 0.06em;
      padding: 0.6rem 1.2rem;
      text-align: left;
    }}
    td {{
      padding: 0.6rem 1.2rem;
      border-top: 1px solid var(--border);
      vertical-align: top;
    }}
    tr:hover td {{ background: #1c2128; }}
    .badge-open  {{ color: var(--green); font-weight: 600; }}
    .badge-closed   {{ color: var(--muted); }}
    .badge-filtered {{ color: var(--yellow); }}
    .banner-text {{
      font-family: 'Consolas', 'Courier New', monospace;
      font-size: 0.78rem;
      color: var(--muted);
      max-width: 500px;
      overflow: hidden;
      text-overflow: ellipsis;
      white-space: nowrap;
    }}
    .no-ports {{
      padding: 1rem 1.2rem;
      color: var(--muted);
      font-style: italic;
    }}
    footer {{
      margin-top: 2.5rem;
      border-top: 1px solid var(--border);
      padding-top: 1rem;
      font-size: 0.75rem;
      color: var(--muted);
    }}
    .disclaimer {{
      background: #2d1b00;
      border: 1px solid #7d4e00;
      border-radius: 6px;
      padding: 0.8rem 1rem;
      margin-bottom: 2rem;
      font-size: 0.8rem;
      color: var(--yellow);
    }}
  </style>
</head>
<body>

<header>
  <h1>&#x1F50D; NetRecon — Scan Report</h1>
  <div class="meta">
    Generated: {scan_date} &nbsp;|&nbsp;
    Target(s): {targets} &nbsp;|&nbsp;
    Speed profile: {speed} &nbsp;|&nbsp;
    Ports scanned: {ports_scanned}
  </div>
</header>

<div class="disclaimer">
  &#x26A0;&#xFE0F;  <strong>Authorised Use Only.</strong>
  This report was generated by NetRecon for <em>authorised</em> security assessments only.
  Scanning systems without explicit written permission may violate local and international law.
</div>

<div class="summary-grid">
  <div class="stat-card"><div class="value">{hosts_scanned}</div><div class="label">Hosts Scanned</div></div>
  <div class="stat-card"><div class="value" style="color:var(--green)">{hosts_alive}</div><div class="label">Hosts Alive</div></div>
  <div class="stat-card"><div class="value" style="color:var(--accent)">{total_open}</div><div class="label">Open Ports</div></div>
  <div class="stat-card"><div class="value">{ports_scanned}</div><div class="label">Ports Per Host</div></div>
</div>

{host_sections}

<footer>
  NetRecon &mdash; Network Reconnaissance Tool &nbsp;|&nbsp;
  For authorised security testing and educational purposes only.
</footer>

</body>
</html>
"""

_HOST_SECTION_TEMPLATE = """\
<div class="host-card">
  <div class="host-header">
    <span class="ip">{ip}</span>
    <span class="hostname">{hostname}</span>
    <span class="os-badge">OS: {os_guess}</span>
  </div>
  {port_table}
</div>
"""

_PORT_ROW_TEMPLATE = """\
      <tr>
        <td><strong>{port}</strong></td>
        <td><span class="badge-{state_class}">{state_upper}</span></td>
        <td>{service}</td>
        <td><span class="banner-text">{banner}</span></td>
      </tr>
"""


def _build_port_table(host: HostResult) -> str:
    if not host.open_ports:
        return '<div class="no-ports">No open ports detected.</div>'

    rows = ""
    for p in host.open_ports:
        rows += _PORT_ROW_TEMPLATE.format(
            port=p.port,
            state_class=p.state,
            state_upper=p.state.upper(),
            service=p.service or "—",
            banner=_escape_html(p.banner) if p.banner else "—",
        )

    return f"""
  <table>
    <thead>
      <tr>
        <th>Port</th>
        <th>State</th>
        <th>Service</th>
        <th>Banner</th>
      </tr>
    </thead>
    <tbody>
{rows}
    </tbody>
  </table>"""


def _escape_html(text: str) -> str:
    return (
        text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
    )


def export_html(
    hosts: list[HostResult],
    output_path: str,
    meta: Optional[dict] = None,
) -> str:
    """
    Build and write an HTML report.
    Returns the absolute path of the written file.
    """
    meta = meta or {}
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    host_sections = ""
    total_open = 0
    for host in hosts:
        total_open += len(host.open_ports)
        hostname_display = f"({host.hostname})" if host.hostname else "(no rDNS)"
        ttl_str = f" TTL={host.ttl}" if host.ttl else ""
        os_display = f"{host.os_guess}{ttl_str}"
        host_sections += _HOST_SECTION_TEMPLATE.format(
            ip=host.ip,
            hostname=hostname_display,
            os_guess=os_display,
            port_table=_build_port_table(host),
        )

    html = _HTML_TEMPLATE.format(
        scan_date=now,
        targets=meta.get("targets", "N/A"),
        speed=meta.get("speed", "normal"),
        ports_scanned=meta.get("ports_scanned", "?"),
        hosts_scanned=meta.get("hosts_scanned", len(hosts)),
        hosts_alive=len(hosts),
        total_open=total_open,
        host_sections=host_sections,
    )

    path = _ensure_extension(output_path, ".html")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(html)
    return os.path.abspath(path)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _ensure_extension(path: str, ext: str) -> str:
    """Append ext to path if it doesn't already end with it."""
    if not path.lower().endswith(ext):
        return path + ext
    return path


def export_all(
    hosts: list[HostResult],
    base_path: str,
    meta: Optional[dict] = None,
) -> dict[str, str]:
    """
    Convenience wrapper — write both HTML and JSON reports.
    Returns {"html": path, "json": path}.
    """
    html_path = export_html(hosts, base_path, meta=meta)
    json_path = export_json(hosts, base_path, meta=meta)
    return {"html": html_path, "json": json_path}
