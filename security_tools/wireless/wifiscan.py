#!/usr/bin/env python3
"""
NeonOS WifiScan - Wireless Network Scanner & Analyzer
Scan nearby WiFi networks, analyze security, show channel usage,
detect evil twins, WPS vulnerabilities
"""

import subprocess
import sys
import os
import re
import json
import time
import argparse
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.5.0"
BANNER = f"""
\033[38;5;39m ██╗    ██╗██╗███████╗██╗███████╗ ██████╗ █████╗ ███╗  ██╗
\033[38;5;75m ██║    ██║██║██╔════╝██║██╔════╝██╔════╝██╔══██╗████╗ ██║
\033[38;5;111m ██║ █╗ ██║██║█████╗  ██║███████╗██║     ███████║██╔██╗██║
\033[38;5;147m ██║███╗██║██║██╔══╝  ██║╚════██║██║     ██╔══██║██║╚████║
\033[38;5;183m ╚███╔███╔╝██║██║     ██║███████║╚██████╗██║  ██║██║ ╚███║
\033[38;5;219m  ╚══╝╚══╝ ╚═╝╚═╝     ╚═╝╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚══╝\033[0m
\033[38;5;244m           NeonOS WifiScan v{VERSION} | Wireless Network Analyzer\033[0m
"""

SECURITY_COLORS = {
    "WPA3":    "\033[38;5;82m",   # green - secure
    "WPA2":    "\033[38;5;226m",  # yellow - ok
    "WPA":     "\033[38;5;208m",  # orange - weak
    "WEP":     "\033[38;5;196m",  # red - broken
    "OPEN":    "\033[38;5;196m",  # red - no encryption
    "WPA2/WPA3": "\033[38;5;82m",
}

BAND_COLORS = {
    "2.4": "\033[38;5;220m",
    "5":   "\033[38;5;51m",
    "6":   "\033[38;5;201m",
}

class WifiNetwork:
    def __init__(self):
        self.ssid:     str = ""
        self.bssid:    str = ""
        self.channel:  int = 0
        self.freq_mhz: int = 0
        self.signal:   int = 0    # dBm
        self.quality:  int = 0    # 0-100
        self.security: str = "OPEN"
        self.cipher:   str = ""
        self.auth:     str = ""
        self.wps:      bool = False
        self.band:     str = "2.4"
        self.vendor:   str = ""

    def signal_bars(self) -> str:
        bars = int((self.quality / 100) * 5)
        filled = "█" * bars
        empty  = "░" * (5 - bars)
        color  = "\033[38;5;82m" if bars >= 4 else \
                 "\033[38;5;226m" if bars >= 2 else "\033[38;5;196m"
        return f"{color}{filled}{empty}\033[0m"

    def security_colored(self) -> str:
        color = SECURITY_COLORS.get(self.security, "\033[38;5;244m")
        return f"{color}{self.security}\033[0m"

# ── Linux iwlist scanner ──────────────────────────────────────────

def parse_iwlist(output: str) -> List[WifiNetwork]:
    networks = []
    current  = None

    for line in output.splitlines():
        line = line.strip()

        if "Cell" in line and "Address:" in line:
            if current:
                networks.append(current)
            current = WifiNetwork()
            m = re.search(r'Address: ([\dA-Fa-f:]{17})', line)
            if m:
                current.bssid = m.group(1).upper()

        if not current:
            continue

        if "ESSID:" in line:
            m = re.search(r'ESSID:"(.*?)"', line)
            current.ssid = m.group(1) if m else "<hidden>"

        elif "Frequency:" in line:
            m = re.search(r'Frequency:([\d.]+) GHz', line)
            if m:
                freq_ghz = float(m.group(1))
                current.freq_mhz = int(freq_ghz * 1000)
                if freq_ghz < 3:
                    current.band = "2.4"
                elif freq_ghz < 6:
                    current.band = "5"
                else:
                    current.band = "6"

        elif "Channel:" in line:
            m = re.search(r'Channel:(\d+)', line)
            if m:
                current.channel = int(m.group(1))

        elif "Signal level=" in line:
            m = re.search(r'Signal level=(-?\d+)', line)
            if m:
                dbm = int(m.group(1))
                current.signal = dbm
                # Convert dBm to quality %: -100dBm=0%, -50dBm=100%
                current.quality = max(0, min(100, 2 * (dbm + 100)))

        elif "Encryption key:off" in line:
            current.security = "OPEN"

        elif "WPA2" in line or "WPA Version 2" in line:
            if "WPA3" in line:
                current.security = "WPA2/WPA3"
            else:
                current.security = "WPA2"

        elif "WPA3" in line:
            current.security = "WPA3"

        elif "WPA" in line and "WPA2" not in current.security:
            current.security = "WPA"

        elif "WEP" in line and "key:" not in line.lower():
            current.security = "WEP"

        elif "WPS" in line:
            current.wps = True

        elif "Group Cipher" in line:
            m = re.search(r'Group Cipher\s*:\s*(\S+)', line)
            if m:
                current.cipher = m.group(1)

    if current:
        networks.append(current)

    return networks

# ── nmcli scanner (fallback) ──────────────────────────────────────

def scan_nmcli() -> List[WifiNetwork]:
    try:
        result = subprocess.run(
            ["nmcli", "-f", "SSID,BSSID,MODE,CHAN,FREQ,RATE,SIGNAL,BARS,SECURITY",
             "device", "wifi", "list"],
            capture_output=True, text=True, timeout=15
        )
        networks = []
        for line in result.stdout.splitlines()[1:]:   # skip header
            parts = re.split(r'\s{2,}', line.strip())
            if len(parts) < 6:
                continue
            n = WifiNetwork()
            n.ssid    = parts[0] if parts[0] != "--" else "<hidden>"
            n.bssid   = parts[1].upper()
            n.channel = int(parts[3]) if parts[3].isdigit() else 0
            try:
                n.signal  = int(parts[5])
                n.quality = n.signal
            except Exception:
                pass
            n.security = parts[-1] if parts[-1] else "OPEN"
            networks.append(n)
        return networks
    except Exception:
        return []

def get_interfaces() -> List[str]:
    try:
        result = subprocess.run(["iwconfig"], capture_output=True, text=True)
        return re.findall(r'^(\w+)\s+IEEE', result.stdout, re.M)
    except Exception:
        return []

def scan_iwlist(iface: str) -> List[WifiNetwork]:
    try:
        result = subprocess.run(
            ["sudo", "iwlist", iface, "scan"],
            capture_output=True, text=True, timeout=20
        )
        return parse_iwlist(result.stdout)
    except Exception:
        return []

# ── Analysis ──────────────────────────────────────────────────────

def detect_evil_twin(networks: List[WifiNetwork]) -> List[tuple]:
    """Networks with same SSID but different BSSID."""
    from collections import defaultdict
    ssid_map = defaultdict(list)
    for n in networks:
        if n.ssid and n.ssid != "<hidden>":
            ssid_map[n.ssid].append(n)
    suspects = [(ssid, nets) for ssid, nets in ssid_map.items() if len(nets) > 1]
    return suspects

def channel_map(networks: List[WifiNetwork]) -> Dict[int, List[str]]:
    from collections import defaultdict
    ch_map = defaultdict(list)
    for n in networks:
        if n.channel:
            ch_map[n.channel].append(n.ssid)
    return dict(sorted(ch_map.items()))

def security_audit(networks: List[WifiNetwork]) -> Dict:
    stats = {"WPA3": 0, "WPA2": 0, "WPA": 0, "WEP": 0, "OPEN": 0, "WPS": 0}
    for n in networks:
        for k in stats:
            if k == "WPS":
                if n.wps: stats["WPS"] += 1
            elif n.security.startswith(k):
                stats[k] += 1
                break
    return stats

# ── Display ───────────────────────────────────────────────────────

def display(networks: List[WifiNetwork], verbose: bool):
    print(f"\n\033[38;5;39m{'─'*100}\033[0m")
    print(f"  {'SSID':<32} {'BSSID':<20} {'CH':>3} {'BAND':<5} {'SIG':>4} {'QUALITY':<8} {'SECURITY':<12} {'WPS'}")
    print(f"\033[38;5;39m{'─'*100}\033[0m")

    networks.sort(key=lambda n: n.signal, reverse=True)

    for n in networks:
        band_color = BAND_COLORS.get(n.band, "")
        ssid_display = (n.ssid[:29] + "…") if len(n.ssid) > 30 else n.ssid
        wps_indicator = "\033[38;5;196mWPS\033[0m" if n.wps else "   "

        print(f"  \033[38;5;220m{ssid_display:<32}\033[0m "
              f"\033[38;5;244m{n.bssid:<20}\033[0m "
              f"{n.channel:>3} "
              f"{band_color}{n.band}GHz\033[0m "
              f"{n.signal:>4}dBm "
              f"{n.signal_bars():<8} "
              f"{n.security_colored():<22} "
              f"{wps_indicator}")

    print(f"\033[38;5;39m{'─'*100}\033[0m")
    print(f"  Total: {len(networks)} networks\n")

    # Security summary
    stats = security_audit(networks)
    print(f"\033[38;5;208m  SECURITY SUMMARY:\033[0m")
    for sec, count in stats.items():
        if count:
            color = SECURITY_COLORS.get(sec.split("/")[0], "\033[38;5;244m")
            bar   = "█" * count
            print(f"  {color}{sec:<12}\033[0m {bar} ({count})")

    # Channel map
    ch = channel_map(networks)
    if ch:
        print(f"\n\033[38;5;208m  CHANNEL USAGE (2.4GHz):\033[0m")
        for chan in [1,6,11]:
            nets = ch.get(chan, [])
            bar  = "█" * len(nets)
            print(f"  Ch {chan:>2}: {bar} ({len(nets)})")

    # Evil twin detection
    twins = detect_evil_twin(networks)
    if twins:
        print(f"\n\033[38;5;196m  ⚠ POTENTIAL EVIL TWINS DETECTED:\033[0m")
        for ssid, nets in twins:
            print(f"  \033[38;5;196m[!]\033[0m SSID '{ssid}' has {len(nets)} BSSIDs:")
            for n in nets:
                print(f"      {n.bssid}  signal: {n.signal}dBm  ch: {n.channel}")

def main():
    print(BANNER)
    ap = argparse.ArgumentParser(description="NeonOS WiFi Scanner")
    ap.add_argument("-i", "--iface",   help="Wireless interface (auto-detect)")
    ap.add_argument("-c", "--count",   type=int, default=1,
                    help="Number of scan sweeps")
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("-o", "--output",  help="Save JSON report")
    ap.add_argument("--nmcli",         action="store_true",
                    help="Use nmcli instead of iwlist")
    args = ap.parse_args()

    all_networks = []

    if args.nmcli or not os.path.exists("/sbin/iwlist"):
        print(f"\033[38;5;39m[*] Scanning via nmcli...\033[0m")
        all_networks = scan_nmcli()
    else:
        iface = args.iface
        if not iface:
            ifaces = get_interfaces()
            iface  = ifaces[0] if ifaces else "wlan0"
        print(f"\033[38;5;39m[*] Interface: {iface}")
        print(f"[*] Sweeps   : {args.count}\033[0m")

        seen_bssids = {}
        for sweep in range(args.count):
            if args.count > 1:
                print(f"\033[38;5;244m[*] Sweep {sweep+1}/{args.count}...\033[0m")
            nets = scan_iwlist(iface)
            for n in nets:
                seen_bssids[n.bssid] = n
            if sweep < args.count - 1:
                time.sleep(2)
        all_networks = list(seen_bssids.values())

    if not all_networks:
        print("\033[38;5;196m[!] No networks found. Try sudo or check interface.\033[0m")
        sys.exit(1)

    print(f"\033[38;5;82m[✓] Found {len(all_networks)} networks\033[0m")
    display(all_networks, args.verbose)

    if args.output:
        report = {
            "timestamp": datetime.now().isoformat(),
            "networks": [vars(n) for n in all_networks],
        }
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\033[38;5;82m[✓] Saved → {args.output}\033[0m")

if __name__ == "__main__":
    main()
