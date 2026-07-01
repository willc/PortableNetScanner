# PortableNetScanner

A single-file, no-install network scanner for your laptop. Point it at
whatever Wi-Fi or Ethernet network you're currently on, and it scans with
`arp-scan` (falling back to `nmap` automatically if that's not installed),
serves a live dashboard on `localhost`, and opens it in your browser
automatically. Rescans on a timer so you can leave it running while you
work — e.g. on a coffee-shop network you're poking at, or troubleshooting
a client's LAN on-site.

This is the portable sibling of [HomeNetScanner](https://github.com/willc/HomeNetScanner),
which does the same thing but lives permanently on a Raspberry Pi/Pi-hole.

![status](https://img.shields.io/badge/status-active-brightgreen)

## Features

- Zero install — one Python file, standard library only
- Works on macOS and Linux (auto-detects the active subnet on both)
- Prefers `arp-scan` for host discovery, falls back to `nmap -sn`
  automatically if `arp-scan` isn't installed or fails (e.g. no `sudo`).
  Hostnames come from the script's own parallel reverse-DNS lookups
- Serves the dashboard on `http://127.0.0.1:<port>` and opens it for you
- Tracks devices across rescans in local state, so a "Tracked Offline"
  list shows what dropped off since you started
- Everything lives under `~/.portablenetscanner/` by default — nothing
  touches system directories, no root filesystem changes, no cron
- Flags decoy ARP replies as **suspicious** instead of trusting them. Some
  hotel/vacation-rental Wi-Fi gear answers ARP requests for every address in
  the subnet with fake, constantly-rotating MACs to stop guests from
  fingerprinting other devices — this shows up as implausible results (e.g.
  the network address itself appearing as a "host", or MACs from an
  IEEE OUI block that hasn't been used since the early 1980s). Those rows
  are marked suspicious and excluded from persistent tracking

## Requirements

- macOS or Linux
- `arp-scan` installed (preferred backend):
  - macOS: `brew install arp-scan`
  - Debian/Ubuntu: `sudo apt install arp-scan`
- `nmap` installed as a fallback if `arp-scan` isn't available:
  - macOS: `brew install nmap`
  - Debian/Ubuntu: `sudo apt install nmap`
- Python 3.7+
- `sudo` is recommended (not required) — ARP-based host discovery needs
  raw sockets to report MAC addresses and vendors. Without it, you'll
  still get a scan, just with less detail per device.

## Usage

```bash
git clone https://github.com/willc/PortableNetScanner.git
cd PortableNetScanner
sudo python3 netscan.py
```

This scans your current subnet, opens `http://127.0.0.1:8765/` in your
default browser, and rescans every 15 minutes until you hit Ctrl+C.

### Options

```bash
sudo python3 netscan.py --once              # scan once, serve it, no rescanning
sudo python3 netscan.py --interval 5         # rescan every 5 minutes instead of 15
sudo python3 netscan.py --port 9000          # serve on a different port
sudo python3 netscan.py --subnet 10.0.1.0/24 # skip auto-detection
sudo python3 netscan.py --no-browser         # don't auto-open a browser tab
sudo python3 netscan.py --no-serve           # just write the HTML file and exit
sudo python3 netscan.py --output-dir ./scan  # write somewhere other than ~/.portablenetscanner
```

Run `python3 netscan.py --help` for the full list.

## How it works

Same approach as HomeNetScanner: an ARP sweep of the detected subnet
(`arp-scan`, or `nmap -sn` as a fallback), merged into a small JSON state
file keyed by MAC address so a device's history survives it changing IP.
Devices seen in the latest scan are `online`; devices that were seen
recently but not in the latest scan are kept as `offline` for 7 days
(`--retention-days`) before being dropped from the list.

Devices with a MAC from the IEEE OUI block `00:00:xx` — essentially never
seen on real modern hardware — are marked `suspicious` and kept out of
persistent tracking entirely. This catches networks that respond to ARP
scans with fake, rotating addresses to block device fingerprinting
(observed on at least one vacation-rental Wi-Fi network in the wild).

## License

MIT — see [LICENSE](LICENSE).
