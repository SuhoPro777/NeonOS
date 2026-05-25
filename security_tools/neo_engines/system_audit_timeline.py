#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   System Audit Timeline v1.0  —  NeonOS              ║
║   "What happened on this OS" — forensic timeline     ║
╚══════════════════════════════════════════════════════╝
"""
import os, sys, re, json, subprocess
from datetime import datetime
from typing import Dict, List

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

EVENT_TYPES = {
    "login":      (G,  "👤 Login"),
    "logout":     (DIM,"🚪 Logout"),
    "sudo":       (Y,  "🔑 Sudo"),
    "fail_login": (R,  "⚠ Failed Login"),
    "cron":       (C,  "⏰ Cron"),
    "service":    (C,  "⚙ Service"),
    "reboot":     (M,  "🔄 Reboot"),
    "install":    (G,  "📦 Install"),
    "network":    (C,  "🌐 Network"),
    "security":   (R,  "🛡 Security"),
    "file_access":(Y,  "📁 File Access"),
    "unknown":    (DIM,"? Event"),
}


def run(cmd: str, timeout: int = 10) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.DEVNULL
        ).decode(errors="ignore").strip()
    except Exception:
        return ""


class TimelineEvent:
    def __init__(self, ts: str, etype: str, user: str, detail: str, source: str):
        self.ts     = ts
        self.etype  = etype
        self.user   = user
        self.detail = detail
        self.source = source

    def to_dict(self) -> Dict:
        return {
            "timestamp": self.ts, "type": self.etype,
            "user": self.user, "detail": self.detail, "source": self.source,
        }


def collect_auth_events() -> List[TimelineEvent]:
    events = []
    # Try auth.log
    for logfile in ["/var/log/auth.log", "/var/log/secure"]:
        raw = run(f"tail -500 {logfile} 2>/dev/null")
        if not raw:
            continue
        for line in raw.split("\n"):
            ts = " ".join(line.split()[:3]) if line else ""
            etype, user, detail = "unknown", "", line[:100]

            if "session opened" in line:
                etype = "login"
                m = re.search(r"for (\w+)", line)
                user = m.group(1) if m else ""
            elif "session closed" in line:
                etype = "logout"
                m = re.search(r"for (\w+)", line)
                user = m.group(1) if m else ""
            elif "Failed password" in line or "authentication failure" in line:
                etype = "fail_login"
                m = re.search(r"user=?(\w+)", line)
                user = m.group(1) if m else ""
            elif "sudo" in line.lower():
                etype = "sudo"
                m = re.search(r"(\w+)\s*:", line)
                user = m.group(1) if m else ""
            else:
                continue

            if ts:
                events.append(TimelineEvent(ts, etype, user, detail.strip(), logfile))
    return events


def collect_login_history() -> List[TimelineEvent]:
    events = []
    raw = run("last -n 50 2>/dev/null")
    for line in raw.split("\n"):
        if not line.strip() or line.startswith("wtmp"):
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        user = parts[0]
        if user in ("reboot", "shutdown"):
            etype = "reboot"
            detail = line[:80]
        else:
            etype = "login"
            detail = line[:80]
        ts = " ".join(parts[4:7]) if len(parts) > 6 else ""
        events.append(TimelineEvent(ts, etype, user, detail, "wtmp/last"))
    return events


def collect_cron_events() -> List[TimelineEvent]:
    events = []
    raw = run("grep -i cron /var/log/syslog 2>/dev/null | tail -100")
    if not raw:
        raw = run("journalctl -u cron --no-pager -n 50 2>/dev/null")
    for line in raw.split("\n"):
        if "CMD" in line or "CRON" in line:
            ts = " ".join(line.split()[:3]) if line else ""
            m = re.search(r"CMD \((.+?)\)", line)
            detail = m.group(0) if m else line[:80]
            mu = re.search(r"\((\w+)\)", line)
            user = mu.group(1) if mu else ""
            events.append(TimelineEvent(ts, "cron", user, detail, "syslog/cron"))
    return events


def collect_package_events() -> List[TimelineEvent]:
    events = []
    # dpkg log
    raw = run("tail -100 /var/log/dpkg.log 2>/dev/null")
    for line in raw.split("\n"):
        if "install" in line or "upgrade" in line:
            parts = line.split()
            ts   = parts[0] + " " + parts[1] if len(parts) >= 2 else ""
            pkg  = parts[3] if len(parts) >= 4 else line
            events.append(TimelineEvent(ts, "install", "root", f"Package: {pkg}", "dpkg.log"))
    return events


def collect_kernel_events() -> List[TimelineEvent]:
    events = []
    raw = run("dmesg --ctime 2>/dev/null | grep -i 'error\\|warn\\|usb\\|net\\|secur' | tail -30")
    for line in raw.split("\n"):
        if not line.strip():
            continue
        # Crude timestamp extract
        m = re.match(r"\[(.*?)\]", line)
        ts = m.group(1).strip() if m else ""
        if "usb" in line.lower():
            etype = "network"
        elif "security" in line.lower() or "denied" in line.lower():
            etype = "security"
        else:
            etype = "unknown"
        events.append(TimelineEvent(ts, etype, "kernel", line[:100], "dmesg"))
    return events


def collect_all() -> List[TimelineEvent]:
    all_events = []
    collectors = [
        ("Auth Log",      collect_auth_events),
        ("Login History", collect_login_history),
        ("Cron Jobs",     collect_cron_events),
        ("Package Install",collect_package_events),
        ("Kernel Events", collect_kernel_events),
    ]
    for name, fn in collectors:
        sys.stdout.write(f"\r  {DIM}Collecting: {name}…{RST}   ")
        sys.stdout.flush()
        try:
            events = fn()
            all_events.extend(events)
        except Exception:
            pass
    print()
    return all_events


def print_timeline(events: List[TimelineEvent], limit: int = 60, filter_type: str = ""):
    if filter_type:
        events = [e for e in events if e.etype == filter_type]

    print(f"\n{M}{B}System Audit Timeline v{VERSION} — NeonOS{RST}")
    print(f"  {DIM}{len(events)} event(s) collected{RST}\n")

    # Group by type summary
    from collections import Counter
    type_counts = Counter(e.etype for e in events)
    print(f"  {C}Summary by type:{RST}")
    for etype, count in type_counts.most_common():
        col, label = EVENT_TYPES.get(etype, (DIM, etype))
        print(f"    {col}{label:<20}{RST} {count}")

    print(f"\n  {C}Timeline (latest {limit}):{RST}")
    print(f"  {'─'*70}")

    for e in events[-limit:]:
        col, label = EVENT_TYPES.get(e.etype, (DIM, "?"))
        user_str = f"{DIM}{e.user:<10}{RST}" if e.user else f"{'':10}"
        ts_str   = f"{DIM}{e.ts:<15}{RST}" if e.ts else f"{'':15}"
        print(f"  {ts_str} {col}{label:<18}{RST} {user_str} {e.detail[:50]}")


def forensic_report(output_file: str):
    """Generate full forensic report."""
    events = collect_all()
    report = {
        "generated": datetime.now().isoformat(),
        "hostname": __import__("socket").gethostname(),
        "total_events": len(events),
        "events": [e.to_dict() for e in events],
    }
    with open(output_file, "w") as f:
        json.dump(report, f, indent=2)
    print(f"{G}✔ Forensic report saved → {output_file}{RST}")
    return events


def main():
    import argparse
    parser = argparse.ArgumentParser(description="System Audit Timeline — NeonOS")
    parser.add_argument("--limit", type=int, default=60, help="Events to display")
    parser.add_argument("--filter", choices=list(EVENT_TYPES.keys()), help="Filter by type")
    parser.add_argument("--forensic", metavar="FILE", help="Save full forensic JSON report")
    args = parser.parse_args()

    if args.forensic:
        events = forensic_report(args.forensic)
    else:
        print(f"{DIM}Collecting system events…{RST}")
        events = collect_all()

    print_timeline(events, args.limit, args.filter or "")


if __name__ == "__main__":
    main()
