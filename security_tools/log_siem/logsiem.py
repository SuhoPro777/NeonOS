#!/usr/bin/env python3
"""
NeonOS LogSIEM - Security Information & Event Management Log Analyzer
Parses system logs for attacks, anomalies, intrusion attempts, brute force
"""

import re
import os
import sys
import json
import gzip
import argparse
import collections
from typing import List, Dict, Tuple, Optional
from datetime import datetime

VERSION = "1.0.0"
BANNER = r"""
 _                 ___ ___ ___ __  __ 
| |   ___  __ _  / __|_ _| __|  \/  |
| |__/ _ \/ _` | \__ \| || _|| |\/| |
|____\___/\__, | |___/___|___|_|  |_|
          |___/
  NeonOS LogSIEM v{} — Log Security Analyzer
""".format(VERSION)

# Regex patterns for threat detection
PATTERNS = {
    "SSH_BRUTE":      (re.compile(r"Failed password for .+ from ([\d.]+) port"),
                       "HIGH",    "SSH brute force attempt"),
    "SSH_INVALID":    (re.compile(r"Invalid user (\S+) from ([\d.]+)"),
                       "MEDIUM",  "SSH invalid user login attempt"),
    "SSH_SUCCESS":    (re.compile(r"Accepted password for (\S+) from ([\d.]+)"),
                       "INFO",    "SSH successful login"),
    "SSH_ROOT":       (re.compile(r"Accepted \w+ for root from ([\d.]+)"),
                       "CRITICAL","SSH root login"),
    "SUDO_FAIL":      (re.compile(r"sudo:.*authentication failure.*user=(\S+)"),
                       "MEDIUM",  "Sudo authentication failure"),
    "SUDO_SUCCESS":   (re.compile(r"sudo:.*COMMAND=(.+)$"),
                       "INFO",    "Sudo command executed"),
    "PORT_SCAN":      (re.compile(r"SYN.*from ([\d.]+).*DPT=(\d+)"),
                       "HIGH",    "Possible port scan (iptables)"),
    "WEB_SQLI":       (re.compile(r'"(?:GET|POST) .*(?:union|select|insert|delete|drop|exec|xp_|sp_).+HTTP',
                                   re.IGNORECASE),
                       "HIGH",    "Web SQL injection attempt"),
    "WEB_XSS":        (re.compile(r'"(?:GET|POST) .*(?:<script|javascript:|onerror=|onload=).+HTTP',
                                   re.IGNORECASE),
                       "HIGH",    "Web XSS attempt"),
    "WEB_TRAVERSAL":  (re.compile(r'"(?:GET|POST) .*(?:\.\./|%2e%2e|%252e).+HTTP',
                                   re.IGNORECASE),
                       "HIGH",    "Web path traversal attempt"),
    "WEB_SHELL":      (re.compile(r'"(?:GET|POST) .*(?:cmd=|exec=|system=|passthru=|shell_exec).+HTTP',
                                   re.IGNORECASE),
                       "CRITICAL","Web shell command injection"),
    "HTTP_404":       (re.compile(r'" 404 '),
                       "LOW",     "HTTP 404 — possible resource enumeration"),
    "HTTP_403":       (re.compile(r'" 403 '),
                       "LOW",     "HTTP 403 — access denied"),
    "KERNEL_OOM":     (re.compile(r"Out of memory|OOM killer|oom-kill"),
                       "HIGH",    "Kernel OOM event"),
    "SEG_FAULT":      (re.compile(r"segfault at|general protection fault"),
                       "MEDIUM",  "Segfault / possible exploitation attempt"),
    "CRON_CHANGE":    (re.compile(r"crontab.*EDIT|cron.*begin edit"),
                       "MEDIUM",  "Crontab modification"),
    "USERADD":        (re.compile(r"useradd|groupadd|usermod"),
                       "HIGH",    "User/group management event"),
    "PASSWD_CHANGE":  (re.compile(r"passwd\[.*password changed"),
                       "MEDIUM",  "Password changed"),
    "SU_ROOT":        (re.compile(r"su.*Successful su for root"),
                       "CRITICAL","su to root"),
    "NETSTAT_BIND":   (re.compile(r"bind.*:([0-9]+).*succeeded"),
                       "INFO",    "New port bound"),
}

class LogEvent:
    def __init__(self, lineno: int, line: str, pattern_name: str,
                 severity: str, desc: str, matched: str):
        self.lineno   = lineno
        self.line     = line.strip()[:120]
        self.name     = pattern_name
        self.severity = severity
        self.desc     = desc
        self.matched  = matched
        self.timestamp = ""
        # Try to extract timestamp
        ts_m = re.match(r"(\w{3}\s+\d+\s+\d+:\d+:\d+)", line)
        if ts_m: self.timestamp = ts_m.group(1)

class LogSIEM:
    def __init__(self, threshold_brute: int = 5):
        self.events: List[LogEvent] = []
        self.threshold_brute = threshold_brute

    def _open_log(self, path: str):
        if path.endswith(".gz"):
            return gzip.open(path, "rt", errors="ignore")
        return open(path, "r", errors="ignore")

    def analyze_file(self, path: str):
        print(f"  [\033[36m*\033[0m] Analyzing: {path}")
        count = 0
        try:
            with self._open_log(path) as f:
                for lineno, line in enumerate(f, 1):
                    for name, (pattern, severity, desc) in PATTERNS.items():
                        m = pattern.search(line)
                        if m:
                            self.events.append(LogEvent(
                                lineno, line, name, severity, desc,
                                m.group(0)[:80] if m.group(0) else ""
                            ))
                            count += 1
        except Exception as e:
            print(f"  [!] Error reading {path}: {e}")
        print(f"       → {count} events detected")
        return count

    def detect_brute_force(self) -> List[Dict]:
        """Detect IPs with many failed SSH attempts"""
        ip_fails: Dict[str, int] = collections.Counter()
        for ev in self.events:
            if ev.name == "SSH_BRUTE":
                m = re.search(r"from ([\d.]+)", ev.line)
                if m: ip_fails[m.group(1)] += 1

        alerts = []
        for ip, count in ip_fails.items():
            if count >= self.threshold_brute:
                alerts.append({
                    "ip": ip, "attempts": count,
                    "severity": "CRITICAL" if count > 50 else "HIGH",
                    "description": f"Brute force: {count} failed SSH attempts"
                })
        return sorted(alerts, key=lambda x: x["attempts"], reverse=True)

    def top_attackers(self, n: int = 10) -> List[Tuple[str, int]]:
        ip_counts: Dict[str, int] = collections.Counter()
        ip_pattern = re.compile(r"(?:from|src=|SRC=|client )([\d.]{7,15})")
        for ev in self.events:
            m = ip_pattern.search(ev.line)
            if m: ip_counts[m.group(1)] += 1
        return ip_counts.most_common(n)

    def report(self, output_file: Optional[str] = None, verbose: bool = False):
        colors = {"CRITICAL": "\033[91m", "HIGH": "\033[31m",
                  "MEDIUM": "\033[33m", "LOW": "\033[34m", "INFO": "\033[36m"}
        reset = "\033[0m"

        brute_alerts = self.detect_brute_force()
        top_ip = self.top_attackers()

        print(f"\n  {'═'*70}")
        print(f"  LOG SIEM REPORT — {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  {'═'*70}")
        print(f"  Total events : {len(self.events)}")

        # Severity summary
        by_sev = collections.Counter(e.severity for e in self.events)
        print(f"  Summary      : "
              f"\033[91mCRIT:{by_sev.get('CRITICAL',0)}\033[0m  "
              f"\033[31mHIGH:{by_sev.get('HIGH',0)}\033[0m  "
              f"\033[33mMED:{by_sev.get('MEDIUM',0)}\033[0m  "
              f"\033[34mLOW:{by_sev.get('LOW',0)}\033[0m")

        if brute_alerts:
            print(f"\n  [\033[91m!\033[0m] Brute Force Detected:")
            for a in brute_alerts[:10]:
                c = colors.get(a["severity"], "")
                print(f"      {c}[{a['severity']}]\033[0m  {a['ip']:<18} {a['attempts']} attempts")

        if top_ip:
            print(f"\n  Top Attacker IPs:")
            for ip, cnt in top_ip[:8]:
                print(f"      {ip:<18} {cnt} events")

        # Print CRITICAL/HIGH events
        high_events = [e for e in self.events if e.severity in ("CRITICAL", "HIGH")]
        if high_events:
            print(f"\n  [\033[31m!\033[0m] High/Critical Events ({len(high_events)}):")
            shown = set()
            for ev in high_events[:30]:
                key = f"{ev.name}:{ev.matched[:40]}"
                if key in shown: continue
                shown.add(key)
                c = colors.get(ev.severity, "")
                ts = f"[{ev.timestamp}] " if ev.timestamp else ""
                print(f"\n      {c}[{ev.severity}]\033[0m {ev.desc}")
                if verbose:
                    print(f"        Line {ev.lineno}: {ev.line[:80]}")

        print(f"\n  {'═'*70}\n")

        if output_file:
            data = {
                "scan_time": datetime.now().isoformat(),
                "total_events": len(self.events),
                "brute_force": brute_alerts,
                "top_ips": [{"ip": ip, "count": c} for ip, c in top_ip],
                "events": [
                    {"lineno": e.lineno, "severity": e.severity,
                     "type": e.name, "desc": e.desc, "line": e.line}
                    for e in self.events if e.severity in ("CRITICAL", "HIGH", "MEDIUM")
                ]
            }
            with open(output_file, "w") as f:
                json.dump(data, f, indent=2)
            print(f"  [\033[32m+\033[0m] Report saved: {output_file}")


DEFAULT_LOG_PATHS = [
    "/var/log/auth.log", "/var/log/syslog", "/var/log/secure",
    "/var/log/nginx/access.log", "/var/log/apache2/access.log",
    "/var/log/kern.log",
]

def main():
    print(BANNER)
    parser = argparse.ArgumentParser(description="NeonOS Log SIEM Analyzer")
    parser.add_argument("files", nargs="*", help="Log files to analyze")
    parser.add_argument("--auto", action="store_true", help="Auto-detect common log files")
    parser.add_argument("-o", "--output", help="JSON output file")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show full log lines")
    parser.add_argument("--brute-threshold", type=int, default=5,
                        help="Failed login count for brute force detection (default: 5)")
    args = parser.parse_args()

    siem = LogSIEM(threshold_brute=args.brute_threshold)
    files = args.files or []

    if args.auto:
        for path in DEFAULT_LOG_PATHS:
            if os.path.exists(path):
                files.append(path)
        if not files:
            print("  [!] No common log files found. Use: logsiem.py /path/to/log")
            sys.exit(1)

    if not files:
        parser.print_help()
        sys.exit(0)

    print(f"\n  [\033[36m*\033[0m] Files to analyze: {len(files)}")
    for f in files:
        siem.analyze_file(f)

    siem.report(args.output, args.verbose)


if __name__ == "__main__":
    main()
