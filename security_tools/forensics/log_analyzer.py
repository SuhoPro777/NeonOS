#!/usr/bin/env python3
"""
NeonOS Log Analyzer - Security Event Log Analysis
Supports: syslog, auth.log, apache, nginx, Windows Event Log
"""

import re, sys, json, gzip, argparse
from collections import defaultdict
from datetime import datetime

class LogAnalyzer:
    def __init__(self):
        self.events = []
        self.stats  = defaultdict(int)
        self.alerts = []

    def parse_auth_log(self, filepath: str):
        failed_logins = defaultdict(int)
        patterns = {
            "failed_password": re.compile(r"Failed password for (\S+) from ([\d.]+)"),
            "accepted_key":    re.compile(r"Accepted publickey for (\S+) from ([\d.]+)"),
            "accepted_pass":   re.compile(r"Accepted password for (\S+) from ([\d.]+)"),
            "sudo":            re.compile(r"sudo:.*COMMAND=(.+)"),
            "new_user":        re.compile(r"new user: name=(\S+)"),
        }

        opener = gzip.open if filepath.endswith('.gz') else open
        with opener(filepath, 'rt', errors='ignore') as f:
            for lineno, line in enumerate(f, 1):
                for event_type, pattern in patterns.items():
                    m = pattern.search(line)
                    if m:
                        self.events.append({
                            "line":  lineno, "type": event_type,
                            "match": m.groups(), "raw": line.strip()
                        })
                        self.stats[event_type] += 1
                        if event_type == "failed_password":
                            ip = m.group(2)
                            failed_logins[ip] += 1

        # Alert on brute force
        for ip, count in failed_logins.items():
            if count >= 10:
                self.alerts.append({
                    "severity": "HIGH",
                    "type": "Brute Force",
                    "msg": f"IP {ip} had {count} failed login attempts"
                })

    def parse_apache_log(self, filepath: str):
        pattern = re.compile(
            r'([\d.]+) - - \[([^\]]+)\] "(\S+) ([^\s"]+)[^"]*" (\d+) (\d+|-)')

        with open(filepath, 'r', errors='ignore') as f:
            for line in f:
                m = pattern.match(line)
                if m:
                    ip, ts, method, path, status, size = m.groups()
                    self.stats[f"http_{status}"] += 1

                    # Detect attacks
                    suspicious = [
                        "../", "etc/passwd", "cmd.exe", "<script",
                        "UNION SELECT", "OR 1=1", "../../../",
                        "phpinfo()", "base64_decode", "eval("
                    ]
                    if any(s in path for s in suspicious):
                        self.alerts.append({
                            "severity": "MEDIUM",
                            "type": "Potential Web Attack",
                            "msg": f"Suspicious request from {ip}: {path[:80]}"
                        })

    def generate_report(self) -> str:
        lines = [
            "=" * 60,
            "  NEONOS LOG ANALYSIS REPORT",
            f"  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            "=" * 60,
            f"\n  Event Statistics:",
        ]
        for k, v in sorted(self.stats.items(), key=lambda x: -x[1]):
            lines.append(f"    {k:<30} {v}")

        if self.alerts:
            lines.append(f"\n  Security Alerts ({len(self.alerts)}):")
            for a in sorted(self.alerts, key=lambda x: x["severity"]):
                lines.append(f"    [{a['severity']}] {a['type']}: {a['msg']}")

        return "\n".join(lines)

def main():
    parser = argparse.ArgumentParser(description="NeonOS Log Analyzer")
    parser.add_argument("logfile")
    parser.add_argument("--type", choices=["auth", "apache", "nginx", "syslog"],
                        default="auth")
    parser.add_argument("-o", "--output")
    args = parser.parse_args()

    analyzer = LogAnalyzer()
    if args.type == "auth":
        analyzer.parse_auth_log(args.logfile)
    elif args.type in ("apache", "nginx"):
        analyzer.parse_apache_log(args.logfile)

    report = analyzer.generate_report()
    print(report)

    if args.output:
        with open(args.output, 'w') as f:
            json.dump({"stats": dict(analyzer.stats),
                       "alerts": analyzer.alerts}, f, indent=2)

if __name__ == "__main__":
    main()
