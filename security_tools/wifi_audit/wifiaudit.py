#!/usr/bin/env python3
"""
NeonOS WiFiAudit - Wireless Network Security Auditor
Analyzes nearby networks, detects weak encryption, rogue APs, PMKID capture
"""

import subprocess
import sys
import os
import re
import time
import json
import argparse
import threading
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 _    _ _ ___ _   _         _ _ _   
| |  | (_) __(_) /_\  _  _ __| (_)_ __ 
| |/\| | | _|| |/ _ \| || / _` | | |  _|
\__/\_/_|_|  |_/_/ \_\\_,_\__,_|_|_|   
     NeonOS WiFiAudit v{} — Wireless Security Auditor
""".format(VERSION)

ENCRYPTION_RISK = {
    "OPN":  ("CRITICAL", "Open network — no encryption"),
    "WEP":  ("CRITICAL", "WEP encryption — crackable in minutes"),
    "WPA":  ("HIGH",     "WPA-TKIP — deprecated, vulnerable to TKIP attacks"),
    "WPA2": ("MEDIUM",   "WPA2 — check for KRACK (CVE-2017-13077)"),
    "WPA3": ("LOW",      "WPA3 — current standard"),
}

class WirelessNetwork:
    def __init__(self, ssid: str, bssid: str, channel: int,
                 signal: int, encryption: str, cipher: str = "", auth: str = ""):
        self.ssid       = ssid
        self.bssid      = bssid
        self.channel    = channel
        self.signal     = signal
        self.encryption = encryption
        self.cipher     = cipher
        self.auth       = auth
        self.flags: List[str] = []
        self.timestamp  = datetime.now().isoformat()

    def risk(self):
        enc = self.encryption.upper()
        for key, val in ENCRYPTION_RISK.items():
            if key in enc:
                return val
        return ("INFO", "Unknown encryption")

    def to_dict(self) -> Dict:
        sev, desc = self.risk()
        return {
            "ssid": self.ssid, "bssid": self.bssid,
            "channel": self.channel, "signal_dbm": self.signal,
            "encryption": self.encryption, "cipher": self.cipher,
            "auth": self.auth, "severity": sev, "risk_desc": desc,
            "flags": self.flags, "timestamp": self.timestamp,
        }


class WiFiAuditor:
    def __init__(self, interface: str = "wlan0"):
        self.interface = interface
        self.networks: List[WirelessNetwork] = []

    def check_root(self) -> bool:
        return os.geteuid() == 0

    def get_interfaces(self) -> List[str]:
        """List wireless interfaces"""
        ifaces = []
        try:
            result = subprocess.run(["iwconfig"], capture_output=True, text=True)
            for line in result.stdout.splitlines():
                if "IEEE" in line or "ESSID" in line:
                    iface = line.split()[0]
                    if iface and iface not in ifaces:
                        ifaces.append(iface)
        except FileNotFoundError:
            # Fallback: parse /proc/net/wireless
            try:
                with open("/proc/net/wireless") as f:
                    for line in f.readlines()[2:]:
                        iface = line.split(":")[0].strip()
                        if iface:
                            ifaces.append(iface)
            except Exception:
                pass
        return ifaces

    def scan_networks_iwlist(self) -> List[WirelessNetwork]:
        """Scan using iwlist"""
        networks = []
        try:
            result = subprocess.run(
                ["iwlist", self.interface, "scan"],
                capture_output=True, text=True, timeout=15
            )
            output = result.stdout

            cells = re.split(r"Cell \d+", output)[1:]
            for cell in cells:
                ssid_m    = re.search(r'ESSID:"(.+?)"', cell)
                bssid_m   = re.search(r"Address: ([0-9A-Fa-f:]{17})", cell)
                chan_m    = re.search(r"Channel:(\d+)", cell)
                sig_m     = re.search(r"Signal level=(-?\d+)", cell)
                enc_m     = re.search(r"Encryption key:(on|off)", cell)
                ie_m      = re.findall(r"IE: (.+)", cell)

                ssid = ssid_m.group(1) if ssid_m else "<hidden>"
                bssid = bssid_m.group(1) if bssid_m else "00:00:00:00:00:00"
                chan = int(chan_m.group(1)) if chan_m else 0
                sig = int(sig_m.group(1)) if sig_m else -100
                enc_on = enc_m.group(1) == "on" if enc_m else False

                enc_type = "OPN"
                if enc_on:
                    enc_type = "WEP"
                    for ie in ie_m:
                        if "WPA2" in ie: enc_type = "WPA2"
                        elif "WPA3" in ie: enc_type = "WPA3"
                        elif "WPA" in ie: enc_type = "WPA"

                net = WirelessNetwork(ssid, bssid, chan, sig, enc_type)
                networks.append(net)
        except Exception as e:
            print(f"  [!] iwlist scan failed: {e}")
        return networks

    def scan_networks_nmcli(self) -> List[WirelessNetwork]:
        """Scan using nmcli (more detailed)"""
        networks = []
        try:
            result = subprocess.run(
                ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY,RSN-FLAGS",
                 "device", "wifi", "list", "--rescan", "yes"],
                capture_output=True, text=True, timeout=20
            )
            for line in result.stdout.splitlines():
                parts = line.split(":")
                if len(parts) >= 5:
                    ssid     = parts[0] or "<hidden>"
                    bssid    = ":".join(parts[1:7]) if len(parts) > 6 else parts[1]
                    try: chan = int(parts[-4])
                    except: chan = 0
                    try: sig = int(parts[-3])
                    except: sig = 0
                    sec = parts[-2] if parts[-2] else "OPN"
                    net = WirelessNetwork(ssid, bssid, chan, sig, sec)
                    networks.append(net)
        except Exception:
            pass
        return networks

    def detect_rogue_ap(self, networks: List[WirelessNetwork]) -> List[str]:
        """Detect potential rogue APs (same SSID, different BSSID)"""
        ssid_map: Dict[str, List[str]] = {}
        for net in networks:
            if net.ssid not in ssid_map:
                ssid_map[net.ssid] = []
            ssid_map[net.ssid].append(net.bssid)

        rogues = []
        for ssid, bssids in ssid_map.items():
            if len(bssids) > 1 and ssid != "<hidden>":
                rogues.append(f"'{ssid}' has {len(bssids)} APs: {', '.join(bssids)}")
        return rogues

    def detect_evil_twin(self, networks: List[WirelessNetwork]) -> List[str]:
        """Detect evil twin via signal anomaly"""
        findings = []
        ssid_signals: Dict[str, List] = {}
        for net in networks:
            if net.ssid not in ssid_signals:
                ssid_signals[net.ssid] = []
            ssid_signals[net.ssid].append((net.bssid, net.signal, net.encryption))

        for ssid, aps in ssid_signals.items():
            if len(aps) > 1:
                encs = set(a[2] for a in aps)
                if len(encs) > 1:
                    findings.append(
                        f"Evil Twin suspect: '{ssid}' — different encryption types: {encs}"
                    )
        return findings

    def audit(self, output_file: Optional[str] = None):
        print(f"\n  [\033[36m*\033[0m] Interface : {self.interface}")
        print(f"  [\033[36m*\033[0m] Scanning nearby wireless networks...\n")

        # Try nmcli first, then iwlist
        networks = self.scan_networks_nmcli()
        if not networks:
            networks = self.scan_networks_iwlist()

        if not networks:
            print("  [!] No networks found. Check interface and permissions.")
            return

        self.networks = networks
        rogues = self.detect_rogue_ap(networks)
        twins  = self.detect_evil_twin(networks)

        print(f"  {'SSID':<25} {'BSSID':<20} {'CH':>3} {'SIG':>5} {'ENC':<8} {'SEVERITY':<10}  DETAIL")
        print(f"  {'─'*25} {'─'*20} {'─'*3} {'─'*5} {'─'*8} {'─'*10}  {'─'*30}")

        stats = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[32m", "INFO": "\033[36m"}
        reset = "\033[0m"

        for net in sorted(networks, key=lambda n: n.signal, reverse=True):
            sev, detail = net.risk()
            stats[sev] = stats.get(sev, 0) + 1
            c = colors.get(sev, "")
            print(f"  {net.ssid[:24]:<25} {net.bssid:<20} {net.channel:>3} "
                  f"{net.signal:>4}dB {net.encryption:<8} {c}{sev:<10}{reset}  {detail}")

        print(f"\n  {'─'*90}")
        print(f"  Networks: {len(networks)} | "
              f"\033[91mCRIT:{stats['CRITICAL']}\033[0m  "
              f"\033[31mHIGH:{stats['HIGH']}\033[0m  "
              f"\033[33mMED:{stats['MEDIUM']}\033[0m  "
              f"\033[32mLOW:{stats['LOW']}\033[0m")

        if rogues:
            print(f"\n  [\033[33m!\033[0m] Rogue AP Detections:")
            for r in rogues:
                print(f"      \033[33m» {r}\033[0m")

        if twins:
            print(f"\n  [\033[91m!\033[0m] Evil Twin Suspects:")
            for t in twins:
                print(f"      \033[91m» {t}\033[0m")

        if output_file:
            data = {
                "interface": self.interface,
                "scan_time": datetime.now().isoformat(),
                "networks": [n.to_dict() for n in networks],
                "rogue_aps": rogues,
                "evil_twins": twins,
            }
            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)
            print(f"\n  [\033[32m+\033[0m] Report saved: {output_file}")

        print()


def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS WiFi Security Auditor")
    parser.add_argument("-i", "--interface", default="wlan0", help="Wireless interface (default: wlan0)")
    parser.add_argument("-o", "--output", help="Save JSON report to file")
    parser.add_argument("--list-ifaces", action="store_true", help="List wireless interfaces")
    args = parser.parse_args()

    auditor = WiFiAuditor(args.interface)

    if args.list_ifaces:
        ifaces = auditor.get_interfaces()
        print(f"  Wireless interfaces: {', '.join(ifaces) if ifaces else 'none found'}")
        sys.exit(0)

    auditor.audit(args.output)


if __name__ == "__main__":
    main()
