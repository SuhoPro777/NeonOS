#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════╗
║   Self-Healing Kernel Assistant v1.0  —  NeonOS      ║
║   Auto-repair | Infected process rollback | Restore  ║
╚══════════════════════════════════════════════════════╝
Monitors the OS and autonomously:
  - Restores corrupted/deleted critical files
  - Kills infected/anomalous processes
  - Rolls back unauthorized config changes
  - Repairs broken services
"""
import os, sys, json, time, shutil, hashlib, subprocess, signal
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field

C="\033[96m"; G="\033[92m"; R="\033[91m"; Y="\033[93m"
M="\033[95m"; B="\033[1m"; DIM="\033[2m"; RST="\033[0m"
VERSION = "1.0.0"

HEAL_DIR     = os.path.expanduser("~/.neon_self_heal_v2")
BACKUP_DIR   = os.path.join(HEAL_DIR, "backups")
SNAPSHOT_DIR = os.path.join(HEAL_DIR, "snapshots")
HEAL_LOG     = os.path.join(HEAL_DIR, "heal.log")

for d in (HEAL_DIR, BACKUP_DIR, SNAPSHOT_DIR):
    os.makedirs(d, exist_ok=True)

# ── Files to protect ──────────────────────────────────────────────
PROTECTED_FILES = [
    "/etc/passwd", "/etc/shadow", "/etc/sudoers",
    "/etc/hosts", "/etc/fstab", "/etc/resolv.conf",
    "/etc/ssh/sshd_config",
]

# ── Services that must always run ─────────────────────────────────
CRITICAL_SERVICES = {
    "sshd":     "SSH daemon",
    "cron":     "Cron scheduler",
    "rsyslog":  "System logging",
    "ufw":      "Firewall",
    "fail2ban": "Intrusion prevention",
}

# ── Processes that should never appear (malware indicators) ───────
BANNED_PROCESS_PATTERNS = [
    r"xmrig",         # crypto miner
    r"stratum\+tcp",  # mining pool
    r"meterpreter",   # metasploit
    r"mimikatz",      # credential theft
    r"nc\s+-e\s+/bin",# netcat shell
    r"bash\s+-i\s+>&",# reverse shell
    r"cryptominer",
    r"kthreadd2",     # fake kernel thread (common malware camouflage)
]


def run(cmd: str, timeout: int = 10) -> Tuple[int, str]:
    try:
        out = subprocess.check_output(
            cmd, shell=True, timeout=timeout, stderr=subprocess.STDOUT
        ).decode(errors="ignore").strip()
        return 0, out
    except subprocess.CalledProcessError as e:
        return e.returncode, e.output.decode(errors="ignore").strip()
    except Exception as e:
        return -1, str(e)


def sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None


def log(action: str, detail: str, level: str = "INFO"):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    entry = f"[{ts}] [{level}] {action}: {detail}"
    col = {
        "INFO": G, "WARN": Y, "CRIT": R + B, "HEAL": M
    }.get(level, DIM)
    print(f"  {col}{entry}{RST}")
    with open(HEAL_LOG, "a") as f:
        f.write(entry + "\n")


# ─────────────────────────────────────────────────────────────────
@dataclass
class HealthReport:
    timestamp: str = ""
    files_checked: int = 0
    files_restored: int = 0
    processes_killed: int = 0
    services_restarted: int = 0
    issues: List[str] = field(default_factory=list)
    healed: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp,
            "files_checked": self.files_checked,
            "files_restored": self.files_restored,
            "processes_killed": self.processes_killed,
            "services_restarted": self.services_restarted,
            "issues": self.issues,
            "healed": self.healed,
        }


class SelfHealingAssistant:

    def __init__(self, dry_run: bool = False):
        self.dry_run  = dry_run
        self.baseline: Dict[str, str] = {}   # path → sha256
        self.load_baseline()

    # ── Baseline management ───────────────────────────────────────

    def load_baseline(self):
        bfile = os.path.join(HEAL_DIR, "file_baseline.json")
        try:
            with open(bfile) as f:
                self.baseline = json.load(f)
        except Exception:
            self.baseline = {}

    def save_baseline(self):
        bfile = os.path.join(HEAL_DIR, "file_baseline.json")
        with open(bfile, "w") as f:
            json.dump(self.baseline, f, indent=2)

    def snapshot_files(self, paths: Optional[List[str]] = None):
        """Create baseline hashes + backup copies of protected files."""
        targets = paths or PROTECTED_FILES
        print(f"\n{M}Creating file snapshot…{RST}")
        count = 0
        for path in targets:
            if not os.path.isfile(path):
                continue
            h = sha256(path)
            if h:
                self.baseline[path] = h
                # Backup copy
                fname = path.replace("/", "_")
                dst = os.path.join(BACKUP_DIR, fname)
                try:
                    shutil.copy2(path, dst)
                    count += 1
                except PermissionError:
                    log("SNAPSHOT", f"Permission denied: {path}", "WARN")
        self.save_baseline()
        print(f"{G}✔ Snapshot: {count} files protected{RST}")

    # ── File integrity healing ─────────────────────────────────────

    def heal_files(self, report: HealthReport) -> int:
        healed = 0
        for path, known_hash in self.baseline.items():
            report.files_checked += 1

            if not os.path.exists(path):
                report.issues.append(f"MISSING: {path}")
                log("FILE_MISSING", path, "CRIT")
                if self._restore_file(path):
                    report.files_restored += 1
                    report.healed.append(f"Restored missing: {path}")
                    healed += 1
                continue

            current = sha256(path)
            if current and current != known_hash:
                report.issues.append(f"MODIFIED: {path}")
                log("FILE_MODIFIED", path, "CRIT")
                if self._restore_file(path):
                    report.files_restored += 1
                    report.healed.append(f"Restored modified: {path}")
                    healed += 1

        return healed

    def _restore_file(self, path: str) -> bool:
        fname = path.replace("/", "_")
        backup = os.path.join(BACKUP_DIR, fname)
        if not os.path.exists(backup):
            log("RESTORE", f"No backup for {path}", "WARN")
            return False
        if self.dry_run:
            log("DRY_RUN", f"Would restore {path} from {backup}", "HEAL")
            return True
        try:
            shutil.copy2(backup, path)
            log("RESTORE", f"Restored {path}", "HEAL")
            return True
        except Exception as e:
            log("RESTORE_FAIL", f"{path}: {e}", "WARN")
            return False

    # ── Process healing ───────────────────────────────────────────

    def heal_processes(self, report: HealthReport) -> int:
        killed = 0
        raw = run("ps aux --no-headers")[1]
        for line in raw.split("\n"):
            parts = line.split(None, 10)
            if len(parts) < 11:
                continue
            try:
                pid     = int(parts[1])
                cmdline = parts[10]
            except (ValueError, IndexError):
                continue

            for pattern in BANNED_PROCESS_PATTERNS:
                import re
                if re.search(pattern, cmdline, re.IGNORECASE):
                    report.issues.append(f"BANNED_PROCESS: PID={pid} {cmdline[:60]}")
                    log("BANNED_PROC", f"PID={pid} {cmdline[:50]}", "CRIT")
                    if self._kill_process(pid):
                        report.processes_killed += 1
                        report.healed.append(f"Killed malicious process PID={pid}")
                        killed += 1
                    break

        return killed

    def _kill_process(self, pid: int) -> bool:
        if self.dry_run:
            log("DRY_RUN", f"Would kill PID {pid}", "HEAL")
            return True
        code, _ = run(f"kill -9 {pid} 2>/dev/null")
        if code == 0:
            log("KILL", f"PID {pid} terminated", "HEAL")
            return True
        log("KILL_FAIL", f"PID {pid}: exit {code}", "WARN")
        return False

    # ── Service healing ───────────────────────────────────────────

    def heal_services(self, report: HealthReport) -> int:
        restarted = 0
        for svc, desc in CRITICAL_SERVICES.items():
            code, status = run(f"systemctl is-active {svc} 2>/dev/null")
            if "active" not in status.lower():
                report.issues.append(f"SERVICE_DOWN: {svc} ({desc})")
                log("SERVICE_DOWN", svc, "WARN")
                if self._restart_service(svc):
                    report.services_restarted += 1
                    report.healed.append(f"Restarted service: {svc}")
                    restarted += 1
        return restarted

    def _restart_service(self, service: str) -> bool:
        if self.dry_run:
            log("DRY_RUN", f"Would restart {service}", "HEAL")
            return True
        code, out = run(f"systemctl restart {service} 2>/dev/null")
        if code == 0:
            log("RESTART", f"Service {service} restarted", "HEAL")
            return True
        log("RESTART_FAIL", f"{service}: {out[:60]}", "WARN")
        return False

    # ── Full heal cycle ───────────────────────────────────────────

    def heal(self) -> HealthReport:
        report = HealthReport(timestamp=datetime.now().isoformat())
        log("HEAL_START", "Full healing cycle", "INFO")

        self.heal_files(report)
        self.heal_processes(report)
        self.heal_services(report)

        log("HEAL_END",
            f"files_restored={report.files_restored} "
            f"procs_killed={report.processes_killed} "
            f"services_restarted={report.services_restarted}", "INFO")
        return report

    def watch(self, interval: float = 30.0):
        """Continuous watch-and-heal loop."""
        print(f"\n{M}{B}Self-Healing Kernel Assistant — WATCH MODE{RST}")
        print(f"{Y}{'DRY RUN — no changes will be made' if self.dry_run else 'LIVE mode — will auto-heal'}{RST}")
        print(f"{DIM}Healing cycle every {interval}s  (Ctrl+C to stop){RST}\n")

        cycle = 0
        try:
            while True:
                cycle += 1
                ts = datetime.now().strftime("%H:%M:%S")
                sys.stdout.write(f"\r  [{ts}] Cycle #{cycle} — scanning…   ")
                sys.stdout.flush()

                report = self.heal()
                if report.issues:
                    print(f"\n  {R}⚠ {len(report.issues)} issue(s) detected and healed:{RST}")
                    for h in report.healed:
                        print(f"    {G}✔ {h}{RST}")

                time.sleep(interval)
        except KeyboardInterrupt:
            print(f"\n{G}Self-healing assistant stopped.{RST}")


def print_report(report: HealthReport):
    print(f"\n{M}{B}Self-Healing Kernel Assistant v{VERSION} — NeonOS{RST}")
    print(f"{'─'*56}")
    print(f"  Timestamp:          {DIM}{report.timestamp}{RST}")
    print(f"  Files checked:      {C}{report.files_checked}{RST}")
    print(f"  Files restored:     {G}{report.files_restored}{RST}")
    print(f"  Processes killed:   {R if report.processes_killed else G}"
          f"{report.processes_killed}{RST}")
    print(f"  Services restarted: {Y if report.services_restarted else G}"
          f"{report.services_restarted}{RST}")

    if report.issues:
        print(f"\n  {R}Issues detected:{RST}")
        for i in report.issues:
            print(f"    {R}• {i}{RST}")
    else:
        print(f"\n  {G}✔ System is healthy — no issues found.{RST}")

    if report.healed:
        print(f"\n  {G}Healed:{RST}")
        for h in report.healed:
            print(f"    {G}✔ {h}{RST}")


def main():
    import argparse
    parser = argparse.ArgumentParser(description="Self-Healing Kernel Assistant — NeonOS")
    parser.add_argument("--snapshot",  action="store_true", help="Create file baseline snapshot")
    parser.add_argument("--heal",      action="store_true", help="Run one healing cycle")
    parser.add_argument("--watch",     action="store_true", help="Continuous healing mode")
    parser.add_argument("--interval",  type=float, default=30.0)
    parser.add_argument("--dry-run",   action="store_true", help="Simulate, no real changes")
    parser.add_argument("-o","--output", help="Save report to JSON")
    args = parser.parse_args()

    assistant = SelfHealingAssistant(dry_run=args.dry_run)

    if args.dry_run:
        print(f"{Y}DRY RUN MODE — no files will be changed{RST}")

    if args.snapshot:
        assistant.snapshot_files()

    elif args.watch:
        assistant.watch(args.interval)

    else:
        # Default: run one heal cycle
        report = assistant.heal()
        print_report(report)
        if args.output:
            with open(args.output, "w") as f:
                json.dump(report.to_dict(), f, indent=2)
            print(f"\n{G}✔ Report saved → {args.output}{RST}")


if __name__ == "__main__":
    main()
