#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   File Behavior Tracker v1.0  —  NeonOS              ║
║   Who touches which files | Hidden behavior detect   ║
╚══════════════════════════════════════════════════════╝
"""
import os, sys, time, subprocess, json, re
from datetime import datetime
from collections import defaultdict
from typing import Dict, List

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

SENSITIVE_PATHS = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/etc/ssh/", "/root/", "/home/", "/.ssh/",
    "/var/log/", "/proc/", "/sys/",
]

SUSPICIOUS_COMBOS = [
    ("read", "/etc/shadow",     "CRITICAL", "Credential file read"),
    ("write", "/tmp/",          "MEDIUM",   "Write to /tmp — staging area"),
    ("exec",  "/tmp/",          "HIGH",     "Execute from /tmp — malware pattern"),
    ("write", "/etc/",          "HIGH",     "Write to /etc — config tampering"),
    ("read",  "/.ssh/",         "HIGH",     "SSH key access"),
    ("write", "/var/log/",      "MEDIUM",   "Log tampering"),
    ("exec",  "/dev/shm/",      "CRITICAL", "Execute from shared memory — fileless malware"),
]


def run(cmd: str, timeout: int = 10) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.DEVNULL
        ).decode().strip()
    except Exception:
        return ""


def get_process_open_files(pid: int) -> List[Dict]:
    files = []
    try:
        raw = run(f"lsof -p {pid} -n -P 2>/dev/null")
        for line in raw.split("\n")[1:]:
            parts = line.split()
            if len(parts) >= 9 and parts[3] not in ("cwd", "rtd", "txt", "DEL"):
                files.append({
                    "fd":   parts[3],
                    "type": parts[4],
                    "name": parts[8] if len(parts) > 8 else "",
                })
    except Exception:
        pass
    return files


def scan_all_processes() -> List[Dict]:
    """Return per-process open file summary."""
    results = []
    procs_raw = run("ps aux --no-headers")
    for line in procs_raw.split("\n"):
        parts = line.split(None, 10)
        if len(parts) < 11:
            continue
        try:
            pid  = int(parts[1])
            user = parts[0]
            cmd  = parts[10][:60]
        except (ValueError, IndexError):
            continue

        files = get_process_open_files(pid)
        if not files:
            continue

        # Check for sensitive file access
        alerts = []
        for f in files:
            fname = f["name"]
            for op, path, severity, desc in SUSPICIOUS_COMBOS:
                if path in fname:
                    alerts.append({
                        "severity": severity,
                        "file": fname,
                        "desc": desc,
                    })

        results.append({
            "pid": pid, "user": user, "cmd": cmd,
            "open_files": len(files),
            "alerts": alerts,
        })

    return results


def watch_directory(path: str, interval: float = 3.0, duration: int = 60):
    """Watch a directory for file changes and identify responsible processes."""
    print(f"\n{M}{B}File Behavior Tracker v{VERSION} — WATCH{RST}")
    print(f"  Watching: {C}{path}{RST}")
    print(f"  Interval: {interval}s for {duration}s  (Ctrl+C to stop)\n")

    def snapshot_dir(p: str) -> Dict[str, float]:
        snap = {}
        try:
            for root, _, files in os.walk(p):
                for f in files:
                    fp = os.path.join(root, f)
                    try:
                        snap[fp] = os.path.getmtime(fp)
                    except Exception:
                        pass
        except Exception:
            pass
        return snap

    prev = snapshot_dir(path)
    t_end = time.time() + duration
    events = []

    try:
        while time.time() < t_end:
            time.sleep(interval)
            curr = snapshot_dir(path)
            ts = datetime.now().strftime("%H:%M:%S")

            # Modified
            for fp, mtime in curr.items():
                if fp in prev and prev[fp] != mtime:
                    # Who is touching this file?
                    accessor = run(f"fuser {fp} 2>/dev/null")
                    proc_names = ""
                    if accessor.strip():
                        for pid in accessor.strip().split():
                            name = run(f"ps -p {pid} -o comm= 2>/dev/null")
                            proc_names += f" [{pid}:{name}]"
                    print(f"  [{ts}] {Y}MODIFIED{RST}  {fp}  {DIM}{proc_names}{RST}")
                    events.append({"event": "modified", "path": fp, "procs": proc_names, "ts": ts})

            # New files
            for fp in set(curr) - set(prev):
                print(f"  [{ts}] {R}CREATED {RST}  {fp}")
                events.append({"event": "created", "path": fp, "ts": ts})

            # Deleted
            for fp in set(prev) - set(curr):
                print(f"  [{ts}] {DIM}DELETED {RST}  {fp}")
                events.append({"event": "deleted", "path": fp, "ts": ts})

            prev = curr

    except KeyboardInterrupt:
        pass

    print(f"\n{G}Watch ended. {len(events)} event(s) detected.{RST}")
    return events


def print_scan(results: List[Dict]):
    print(f"\n{M}{B}File Behavior Tracker v{VERSION} — Process Scan{RST}")
    print(f"  {DIM}Scanned {len(results)} processes{RST}\n")

    alert_procs = [r for r in results if r["alerts"]]
    safe_procs  = [r for r in results if not r["alerts"]]

    if alert_procs:
        print(f"{R}{B}⚠ Suspicious File Access:{RST}")
        for r in alert_procs:
            print(f"\n  PID {C}{r['pid']}{RST}  {B}{r['cmd'][:50]}{RST}  "
                  f"{DIM}(user={r['user']}){RST}")
            for a in r["alerts"]:
                col = R + B if a["severity"] == "CRITICAL" else Y
                print(f"    {col}[{a['severity']}]{RST}  {a['desc']}  {DIM}{a['file']}{RST}")
    else:
        print(f"{G}✔ No suspicious file access detected.{RST}")

    print(f"\n{DIM}Clean processes: {len(safe_procs)}{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="File Behavior Tracker — NeonOS")
    subp = parser.add_subparsers(dest="cmd")

    sp_scan = subp.add_parser("scan", help="Scan all processes for suspicious file access")
    sp_scan.add_argument("-o", "--output", help="JSON output file")

    sp_watch = subp.add_parser("watch", help="Watch directory for changes")
    sp_watch.add_argument("path", help="Directory to watch")
    sp_watch.add_argument("--interval", type=float, default=3.0)
    sp_watch.add_argument("--duration", type=int, default=60)
    sp_watch.add_argument("-o", "--output", help="JSON output file")

    args = parser.parse_args()

    if args.cmd == "scan" or not args.cmd:
        results = scan_all_processes()
        print_scan(results)
        if hasattr(args, "output") and args.output:
            with open(args.output, "w") as f:
                json.dump(results, f, indent=2)

    elif args.cmd == "watch":
        events = watch_directory(args.path, args.interval, args.duration)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(events, f, indent=2)


if __name__ == "__main__":
    main()
