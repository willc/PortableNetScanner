#!/usr/bin/env python3
"""
PortableNetScanner

Run this on any macOS or Linux laptop to scan whatever network you're
currently connected to and browse the results at http://127.0.0.1:<port>.
No install, no cron, no root filesystem changes — everything lives under
--output-dir (default ~/.portablenetscanner).
"""

import argparse
import concurrent.futures
import functools
import html
import http.server
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import webbrowser
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta

TS_FMT = "%Y-%m-%d %H:%M:%S"
SCAN_TIMEOUT = 120  # seconds
DNS_TIMEOUT = 2.0  # seconds per reverse-lookup
DNS_MAX_WORKERS = 16

# MAC prefixes from IEEE's earliest (early-1980s) OUI block. Real modern
# consumer/IoT hardware essentially never carries one of these — seeing them
# is a strong signal of decoy ARP replies from anti-scanning network gear
# (common on hotel/vacation-rental Wi-Fi), not real devices.
SUSPICIOUS_MAC_PREFIX = "00:00:"

# --- helpers ---------------------------------------------------------------


def log(msg):
    ts = datetime.now().strftime(TS_FMT)
    print(f"[{ts}] {msg}", file=sys.stderr)


def detect_subnet():
    system = platform.system()
    if system == "Darwin":
        return _detect_subnet_macos()
    return _detect_subnet_linux()


def _detect_subnet_linux():
    out = subprocess.run(
        ["ip", "-o", "-4", "addr", "show"], capture_output=True, text=True, check=True
    ).stdout
    for line in out.splitlines():
        parts = line.split()
        iface = parts[1]
        if iface == "lo":
            continue
        cidr = parts[3]
        return str(ipaddress.ip_network(cidr, strict=False))
    raise RuntimeError("Could not auto-detect a local subnet; pass --subnet explicitly")


def _detect_subnet_macos():
    route_out = subprocess.run(
        ["route", "-n", "get", "default"], capture_output=True, text=True, check=True
    ).stdout
    m = re.search(r"interface:\s*(\S+)", route_out)
    if not m:
        raise RuntimeError("Could not determine default network interface; pass --subnet explicitly")
    iface = m.group(1)

    ifconfig_out = subprocess.run(
        ["ifconfig", iface], capture_output=True, text=True, check=True
    ).stdout
    m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+)", ifconfig_out)
    if not m:
        raise RuntimeError(f"Could not read IPv4 address on {iface}; pass --subnet explicitly")
    ip_str, mask_hex = m.groups()
    prefixlen = bin(int(mask_hex, 16)).count("1")
    return str(ipaddress.ip_network(f"{ip_str}/{prefixlen}", strict=False))


def have_arp_scan():
    return shutil.which("arp-scan") is not None


def run_arp_scan(subnet):
    """Preferred backend: a purpose-built ARP scanner. In practice it's been
    more reliable than nmap's ARP mode — it doesn't hit the macOS `dnet`
    device-open issue, and on at least one hostile network it returned real
    devices where nmap's ARP sweep got fed decoy replies."""
    cmd = ["arp-scan", "--plain", subnet]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT)
    if result.returncode != 0:
        raise RuntimeError(f"arp-scan failed ({result.returncode}): {result.stderr.strip()}")

    devices = []
    for line in result.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 2:
            continue
        ip, mac = parts[0].strip(), parts[1].strip()
        vendor = parts[2].strip() if len(parts) > 2 else ""
        if vendor.startswith("(Unknown"):
            vendor = ""
        devices.append({"ip": ip, "hostname": "", "mac": mac, "vendor": vendor})
    return devices


def run_nmap_scan(subnet):
    cmd = ["nmap", "-sn", "-oX", "-", subnet]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT)

    if result.returncode != 0 and "Failed to open device" in result.stderr:
        # Known macOS/Homebrew nmap quirk: raw Ethernet-frame injection (dnet)
        # can't open the interface even as root, often due to a VPN/content-
        # filter network extension holding the packet-capture layer. Falling
        # back to raw-IP pings avoids that layer entirely, at the cost of
        # MAC/vendor info (which comes from ARP replies).
        log("nmap couldn't open the network device for ARP scanning (common on macOS with a")
        log("VPN or security extension running). Retrying with --send-ip (no MAC/vendor data)...")
        cmd = ["nmap", "-sn", "--send-ip", "-oX", "-", subnet]
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=SCAN_TIMEOUT)

    if result.returncode != 0:
        raise RuntimeError(f"nmap failed ({result.returncode}): {result.stderr.strip()}")

    root = ET.fromstring(result.stdout)
    devices = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is None or status.get("state") != "up":
            continue

        ip, mac, vendor, hostname = None, None, None, None
        for addr in host.findall("address"):
            addrtype = addr.get("addrtype")
            if addrtype == "ipv4":
                ip = addr.get("addr")
            elif addrtype == "mac":
                mac = addr.get("addr")
                vendor = addr.get("vendor") or ""

        hostnames_el = host.find("hostnames")
        if hostnames_el is not None:
            hn = hostnames_el.find("hostname")
            if hn is not None:
                hostname = hn.get("name")

        if ip:
            devices.append({"ip": ip, "hostname": hostname or "", "mac": mac or "", "vendor": vendor or ""})
    return devices


def is_suspicious_mac(mac):
    return bool(mac) and mac.lower().startswith(SUSPICIOUS_MAC_PREFIX)


def filter_and_flag(raw_devices, subnet):
    """Drop the network/broadcast address (never a real host) and flag MACs
    from the obsolete 00:00:xx OUI block as suspicious rather than trusting
    them as real devices."""
    net = ipaddress.ip_network(subnet, strict=False)
    invalid_ips = {str(net.network_address), str(net.broadcast_address)}

    devices = []
    for d in raw_devices:
        if not d["ip"] or d["ip"] in invalid_ips:
            continue
        devices.append({**d, "suspicious": is_suspicious_mac(d["mac"])})
    return devices


def resolve_hostnames(devices):
    """Fill in any missing hostname via reverse DNS, in parallel and with a
    short timeout so a handful of unresolvable IPs don't stall the scan."""
    missing = [d for d in devices if not d["hostname"]]
    if not missing:
        return devices

    def lookup(ip):
        try:
            socket.setdefaulttimeout(DNS_TIMEOUT)
            return ip, socket.gethostbyaddr(ip)[0]
        except (socket.herror, socket.gaierror, socket.timeout, OSError):
            return ip, ""

    with concurrent.futures.ThreadPoolExecutor(max_workers=DNS_MAX_WORKERS) as pool:
        results = dict(pool.map(lookup, (d["ip"] for d in missing)))

    for d in devices:
        if not d["hostname"]:
            d["hostname"] = results.get(d["ip"], "")
    return devices


def scan_network(subnet):
    raw = None
    if have_arp_scan():
        try:
            raw = run_arp_scan(subnet)
        except Exception as e:
            log(f"arp-scan failed ({e}); falling back to nmap...")
    if raw is None:
        raw = run_nmap_scan(subnet)
    devices = filter_and_flag(raw, subnet)
    return resolve_hostnames(devices)


def load_state(state_path):
    if os.path.exists(state_path):
        with open(state_path) as f:
            return json.load(f)
    return {}


def save_state(state, state_path):
    os.makedirs(os.path.dirname(state_path), exist_ok=True)
    tmp = state_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, state_path)


def update_state(state, seen_devices, now, retention_days):
    """Only ever called with non-suspicious devices — decoy MACs rotate every
    scan and would otherwise bloat state.json with junk entries forever."""
    now_str = now.strftime(TS_FMT)
    seen_keys = set()

    for d in seen_devices:
        key = d["mac"] or d["ip"]
        seen_keys.add(key)
        entry = state.get(key, {})
        entry.update(
            {
                "ip": d["ip"],
                "mac": d["mac"] or entry.get("mac", ""),
                "hostname": d["hostname"] or entry.get("hostname", ""),
                "vendor": d["vendor"] or entry.get("vendor", ""),
                "status": "online",
                "last_seen": now_str,
                "first_seen": entry.get("first_seen", now_str),
            }
        )
        state[key] = entry

    cutoff = now - timedelta(days=retention_days)
    for key, entry in list(state.items()):
        if key in seen_keys:
            continue
        entry["status"] = "offline"
        try:
            last_seen = datetime.strptime(entry["last_seen"], TS_FMT)
        except (KeyError, ValueError):
            last_seen = cutoff
        if last_seen < cutoff:
            del state[key]

    return state


def render_html(state, subnet, scan_seconds, now, refresh_minutes, suspicious_devices=None):
    suspicious_devices = suspicious_devices or []
    devices = list(state.values())
    online = sorted(
        (d for d in devices if d["status"] == "online"),
        key=lambda d: ipaddress.ip_address(d["ip"]),
    )
    offline = sorted(
        (d for d in devices if d["status"] == "offline"),
        key=lambda d: d["last_seen"],
        reverse=True,
    )
    now_str = now.strftime(TS_FMT)
    suspicious = sorted(suspicious_devices, key=lambda d: ipaddress.ip_address(d["ip"]))
    ordered = online + suspicious + offline

    def esc(v):
        return html.escape(v) if v else '<span class="muted">&mdash;</span>'

    rows = []
    for d in ordered:
        status = "suspicious" if d.get("suspicious") else d.get("status", "online")
        last_seen = d.get("last_seen", now_str)
        rows.append(
            "      <tr>"
            f'<td><span class="badge {status}">{status}</span></td>'
            f'<td class="ip">{esc(d["ip"])}</td>'
            f'<td>{esc(d["hostname"])}</td>'
            f'<td class="mac">{esc(d["mac"])}</td>'
            f'<td>{esc(d["vendor"])}</td>'
            f'<td class="muted">{esc(last_seen)}</td>'
            "</tr>"
        )
    rows_html = "\n".join(rows) if rows else '      <tr><td colspan="6" class="muted">No devices found</td></tr>'

    refresh_note = f"refreshes every {refresh_minutes} min" if refresh_minutes else "single scan, not refreshing"
    refresh_tag = f'<meta http-equiv="refresh" content="{refresh_minutes * 60}">' if refresh_minutes else ""

    warning_html = ""
    if suspicious:
        warning_html = (
            '  <div class="warning">'
            f"&#9888; {len(suspicious)} result(s) below have MAC addresses from a decades-obsolete "
            "vendor block that real modern devices don't use. This usually means the network is "
            "returning fake ARP replies to block scanning (common on hotel/vacation-rental Wi-Fi) "
            "&mdash; those rows are marked <strong>suspicious</strong> and are not trustworthy."
            "</div>\n"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Local Network Map</title>
{refresh_tag}
<style>
  :root {{ color-scheme: dark light; }}
  body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: #10141a;
    color: #e6e9ef;
    margin: 0;
    padding: 2rem 1.5rem 4rem;
  }}
  .header {{
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    flex-wrap: wrap;
    gap: 0.75rem;
    max-width: 1000px;
    margin: 0 auto 0.25rem;
  }}
  h1 {{ font-size: 1.4rem; margin: 0; }}
  .stats {{ display: flex; gap: 0.6rem; }}
  .stat {{
    border-radius: 999px;
    padding: 0.25rem 0.8rem;
    font-size: 0.82rem;
    font-weight: 600;
    white-space: nowrap;
  }}
  .stat.online {{ background: #16301f; color: #4ade80; }}
  .stat.offline {{ background: #2a1c1c; color: #f2a3a3; }}
  .stat.suspicious {{ background: #362615; color: #f2c14e; }}
  .meta {{
    color: #8b93a3;
    font-size: 0.82rem;
    margin: 0 auto 1.5rem;
    max-width: 1000px;
  }}
  .warning {{
    max-width: 1000px;
    margin: 0 auto 1.5rem;
    background: #362615;
    border: 1px solid #5a4420;
    color: #f2c14e;
    border-radius: 8px;
    padding: 0.7rem 1rem;
    font-size: 0.85rem;
    line-height: 1.4;
  }}
  table {{
    width: 100%;
    max-width: 1000px;
    margin: 0 auto;
    border-collapse: collapse;
    background: #171c25;
    border-radius: 8px;
    overflow: hidden;
    box-shadow: 0 1px 3px rgba(0,0,0,0.4);
  }}
  th, td {{
    text-align: left;
    padding: 0.6rem 0.9rem;
    border-bottom: 1px solid #232a36;
    font-size: 0.88rem;
  }}
  th {{
    background: #1d2430;
    color: #9aa4b8;
    font-weight: 600;
    text-transform: uppercase;
    font-size: 0.72rem;
    letter-spacing: 0.04em;
  }}
  tr:last-child td {{ border-bottom: none; }}
  tr:hover td {{ background: #1c2330; }}
  td.ip {{ font-variant-numeric: tabular-nums; color: #7fd0ff; }}
  td.mac {{
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 0.8rem;
    color: #b6bdca;
  }}
  .muted {{ color: #556074; }}
  .badge {{
    display: inline-block;
    border-radius: 4px;
    padding: 0.15rem 0.5rem;
    font-size: 0.7rem;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.03em;
  }}
  .badge.online {{ background: #16301f; color: #4ade80; }}
  .badge.offline {{ background: #2a1c1c; color: #f2a3a3; }}
  .badge.suspicious {{ background: #362615; color: #f2c14e; }}
</style>
</head>
<body>
  <div class="header">
    <h1>Local Network Map</h1>
    <div class="stats">
      <span class="stat online">Online: {len(online)}</span>
      {f'<span class="stat suspicious">Suspicious: {len(suspicious)}</span>' if suspicious else ''}
      <span class="stat offline">Tracked Offline: {len(offline)}</span>
    </div>
  </div>
  <div class="meta">
    Subnet {html.escape(subnet)} &middot; scan took {scan_seconds:.1f}s &middot;
    last updated {now_str} ({refresh_note})
  </div>
{warning_html}  <table>
    <thead>
      <tr><th>Status</th><th>IP Address</th><th>Hostname</th><th>MAC Address</th><th>Vendor</th><th>Last Seen</th></tr>
    </thead>
    <tbody>
{rows_html}
    </tbody>
  </table>
</body>
</html>
"""


def write_atomic(path, content):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = path + ".tmp"
    with open(tmp_path, "w") as f:
        f.write(content)
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, path)


def do_scan(subnet, output_dir, state_path, retention_days, refresh_minutes):
    now = datetime.now()
    seen = scan_network(subnet)
    elapsed = (datetime.now() - now).total_seconds()
    trustworthy = [d for d in seen if not d["suspicious"]]
    suspicious = [d for d in seen if d["suspicious"]]
    log(f"Found {len(trustworthy)} devices online in {elapsed:.1f}s"
        + (f" ({len(suspicious)} suspicious, excluded from tracking)" if suspicious else ""))

    state = load_state(state_path)
    state = update_state(state, trustworthy, now, retention_days)
    save_state(state, state_path)

    page = render_html(state, subnet, elapsed, now, refresh_minutes, suspicious_devices=suspicious)
    write_atomic(os.path.join(output_dir, "index.html"), page)


def scan_loop(subnet, output_dir, state_path, interval_minutes, retention_days, stop_event):
    while not stop_event.is_set():
        try:
            do_scan(subnet, output_dir, state_path, retention_days, interval_minutes)
        except Exception as e:
            log(f"ERROR: {e}")
        if stop_event.wait(interval_minutes * 60):
            break


def serve(output_dir, port):
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=output_dir)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd


def parse_args():
    p = argparse.ArgumentParser(description="Scan the local subnet and serve a device dashboard on localhost.")
    p.add_argument("--subnet", default=None, help="CIDR to scan, e.g. 192.168.1.0/24 (default: auto-detect)")
    p.add_argument("--output-dir", default=os.path.expanduser("~/.portablenetscanner/output"), help="Directory to write index.html into")
    p.add_argument("--state-path", default=os.path.expanduser("~/.portablenetscanner/state.json"), help="Path to the persistent JSON state file")
    p.add_argument("--port", type=int, default=8765, help="Local port to serve the dashboard on")
    p.add_argument("--interval", type=int, default=15, help="Minutes between rescans (ignored with --once)")
    p.add_argument("--retention-days", type=int, default=7, help="Days to keep an offline device before dropping it")
    p.add_argument("--once", action="store_true", help="Scan once, serve the result, and don't rescan on a timer")
    p.add_argument("--no-browser", action="store_true", help="Don't auto-open the dashboard in a browser")
    p.add_argument("--no-serve", action="store_true", help="Write the HTML file and exit, without starting a local server")
    return p.parse_args()


def main():
    args = parse_args()

    if os.geteuid() != 0:
        log("Warning: not running as root. ARP scanning needs raw sockets, so MAC addresses/")
        log("vendors and some hosts may be missing. Try: sudo python3 netscan.py")

    subnet = args.subnet or detect_subnet()
    log(f"Scanning {subnet}")

    refresh_minutes = 0 if args.once else args.interval
    do_scan(subnet, args.output_dir, args.state_path, args.retention_days, refresh_minutes)

    if args.no_serve:
        log(f"Wrote {os.path.join(args.output_dir, 'index.html')}")
        return

    httpd = serve(args.output_dir, args.port)
    url = f"http://127.0.0.1:{args.port}/"
    log(f"Serving at {url}")

    if not args.no_browser:
        webbrowser.open(url)

    if args.once:
        log("Single-scan mode — press Ctrl+C to stop the server.")
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
        httpd.shutdown()
        return

    stop_event = threading.Event()
    scan_thread = threading.Thread(
        target=scan_loop,
        args=(subnet, args.output_dir, args.state_path, args.interval, args.retention_days, stop_event),
        daemon=True,
    )
    scan_thread.start()

    log(f"Rescanning every {args.interval} min — press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    stop_event.set()
    httpd.shutdown()


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log(f"ERROR: {e}")
        sys.exit(1)
