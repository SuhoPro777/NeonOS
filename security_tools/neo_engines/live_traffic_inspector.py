#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   LiveTraffic Inspector v1.0  —  NeonOS              ║
║   Packet + behavior analysis  |  "who is spying?"   ║
╚══════════════════════════════════════════════════════╝
"""
import os, sys, time, json, socket, struct, subprocess, threading
from collections import defaultdict, deque
from datetime import datetime
from typing import Dict, List

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"


# ── Traffic Behavior Groups ────────────────────────────────────────
BEHAVIOR_GROUPS = {
    "normal_web":    {"ports": {80, 443}, "label": "Normal Web", "color": G},
    "encrypted":     {"ports": {443, 8443, 993, 995, 465}, "label": "Encrypted", "color": G},
    "file_transfer": {"ports": {21, 22, 69, 2049, 445, 139}, "label": "File Transfer", "color": Y},
    "remote_access": {"ports": {22, 23, 3389, 5900, 4444}, "label": "Remote Access", "color": Y},
    "database":      {"ports": {3306, 5432, 1433, 1521, 27017, 6379}, "label": "Database", "color": Y},
    "suspicious":    {"ports": {4444, 1337, 31337, 12345, 8888, 9999}, "label": "⚠ Suspicious", "color": R},
    "dns":           {"ports": {53}, "label": "DNS", "color": C},
    "mail":          {"ports": {25, 110, 143, 587}, "label": "Mail", "color": DIM},
}

SPY_INDICATORS = {
    "high_frequency_external": "Sending data to external IP at high rate",
    "unusual_port":            "Non-standard port outbound connection",
    "beacon_pattern":          "Regular interval connections (C2 beacon pattern)",
    "large_upload":            "Large outbound data transfer",
    "dns_tunneling":           "Unusually large DNS packets",
}


class ConnectionTracker:
    """Tracks active connections and detects behavioral patterns."""

    def __init__(self):
        self.connections: Dict[str, Dict] = {}
        self.history: deque = deque(maxlen=500)
        self.spy_alerts: List[str] = []
        self._lock = threading.Lock()
        self.local_ips = self._get_local_ips()

    @staticmethod
    def _get_local_ips() -> set:
        ips = {"127.0.0.1", "::1"}
        try:
            out = subprocess.check_output(
                "ip -4 addr show | grep inet | awk '{print $2}' | cut -d/ -f1",
                shell=True, stderr=subprocess.DEVNULL
            ).decode()
            for line in out.strip().split("\n"):
                if line.strip():
                    ips.add(line.strip())
        except Exception:
            pass
        return ips

    def _group_connection(self, port: int) -> Dict:
        for gname, ginfo in BEHAVIOR_GROUPS.items():
            if port in ginfo["ports"]:
                return ginfo
        return {"label": "Other", "color": DIM}

    def is_external(self, ip: str) -> bool:
        if ip in self.local_ips:
            return False
        try:
            addr = ipaddress_check(ip)
            return addr
        except Exception:
            return True

    def snapshot(self) -> List[Dict]:
        """Get current connections via ss."""
        conns = []
        try:
            raw = subprocess.check_output(
                "ss -tnp 2>/dev/null", shell=True
            ).decode()
            for line in raw.strip().split("\n")[1:]:
                parts = line.split()
                if len(parts) < 5:
                    continue
                state = parts[0]
                local  = parts[3]
                remote = parts[4]
                proc   = parts[5] if len(parts) > 5 else ""
                r_ip, _, r_port = remote.rpartition(":")
                try:
                    port = int(r_port)
                except ValueError:
                    port = 0
                group = self._group_connection(port)
                conns.append({
                    "state": state, "local": local, "remote": remote,
                    "remote_ip": r_ip, "remote_port": port,
                    "process": proc,
                    "group_label": group["label"],
                    "group_color": group["color"],
                    "external": r_ip not in ("*", "0.0.0.0", "") and
                                not r_ip.startswith("127.") and
                                not r_ip.startswith("192.168.") and
                                not r_ip.startswith("10."),
                })
        except Exception:
            pass
        return conns

    def detect_spy_patterns(self, conns: List[Dict]) -> List[str]:
        alerts = []
        ext_conns = [c for c in conns if c["external"]]

        # High-frequency external connections
        ext_ips = defaultdict(int)
        for c in ext_conns:
            ext_ips[c["remote_ip"]] += 1
        for ip, count in ext_ips.items():
            if count > 5:
                alerts.append(f"[HIGH-FREQ] {ip} has {count} concurrent connections — {SPY_INDICATORS['high_frequency_external']}")

        # Suspicious ports
        for c in conns:
            if c["remote_port"] in {4444, 1337, 31337, 12345}:
                alerts.append(f"[SUSPECT PORT] {c['remote']} port {c['remote_port']} — {SPY_INDICATORS['unusual_port']}")

        return alerts


def ipaddress_check(ip: str) -> bool:
    """Return True if IP is routable (external)."""
    try:
        # crude check: private ranges
        parts = list(map(int, ip.split(".")))
        if parts[0] == 10: return False
        if parts[0] == 172 and 16 <= parts[1] <= 31: return False
        if parts[0] == 192 and parts[1] == 168: return False
        if parts[0] == 127: return False
        return True
    except Exception:
        return False


def print_grouped(conns: List[Dict]):
    by_group = defaultdict(list)
    for c in conns:
        by_group[c["group_label"]].append(c)

    for group, items in sorted(by_group.items()):
        color = items[0]["group_color"]
        print(f"\n  {color}{B}[{group}]{RST}  {DIM}({len(items)} connections){RST}")
        for c in items[:8]:
            ext_flag = f" {R}[EXT]{RST}" if c["external"] else ""
            print(f"    {c['local']:<22} → {C}{c['remote']:<30}{RST}{ext_flag}  {DIM}{c['process'][:30]}{RST}")
        if len(items) > 8:
            print(f"    {DIM}… and {len(items)-8} more{RST}")


def monitor_live(interval: float = 3.0, duration: int = 60):
    """Real-time monitoring loop."""
    tracker = ConnectionTracker()
    print(f"\n{M}{B}LiveTraffic Inspector — Real-time mode{RST}")
    print(f"{DIM}Refreshing every {interval}s for {duration}s  (Ctrl+C to stop){RST}")

    t_end = time.time() + duration
    try:
        while time.time() < t_end:
            conns = tracker.snapshot()
            os.system("clear")
            print(f"{M}{B}NeonOS LiveTraffic Inspector v{VERSION}{RST}  "
                  f"{DIM}[{datetime.now():%H:%M:%S}]{RST}  "
                  f"{C}{len(conns)} connections{RST}")

            print_grouped(conns)

            alerts = tracker.detect_spy_patterns(conns)
            if alerts:
                print(f"\n  {R}{B}⚠ SPY DETECTION ALERTS:{RST}")
                for a in alerts:
                    print(f"  {R}  • {a}{RST}")

            print(f"\n{DIM}Press Ctrl+C to stop{RST}")
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n{G}Monitoring stopped.{RST}")


def one_shot():
    tracker = ConnectionTracker()
    conns = tracker.snapshot()
    print(f"\n{M}{B}LiveTraffic Inspector v{VERSION} — Snapshot{RST}  "
          f"{DIM}[{datetime.now():%H:%M:%S}]{RST}\n")
    print(f"  Total connections: {C}{len(conns)}{RST}")
    print_grouped(conns)

    alerts = tracker.detect_spy_patterns(conns)
    if alerts:
        print(f"\n{R}{B}⚠ SPY DETECTION:{RST}")
        for a in alerts:
            print(f"  {R}• {a}{RST}")
    else:
        print(f"\n{G}✔ No spy patterns detected.{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="LiveTraffic Inspector — NeonOS")
    parser.add_argument("--live", action="store_true", help="Real-time monitor mode")
    parser.add_argument("--interval", type=float, default=3.0, help="Refresh interval (s)")
    parser.add_argument("--duration", type=int, default=60, help="Monitor duration (s)")
    args = parser.parse_args()

    if args.live:
        monitor_live(args.interval, args.duration)
    else:
        one_shot()


if __name__ == "__main__":
    main()
