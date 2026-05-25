#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Self-Healing System Core v1.0               ║
║     OS o'zini o'zi davolash va tiklash mexanizmi         ║
╚══════════════════════════════════════════════════════════╝

Agar OS buzilsa:
  - System fayllarni restore qiladi
  - Zararli processlarni o'chiradi
  - Konfiguratsiyani tiklaydi
  - Snapshot'dan rollback qiladi
  - Integrity verification

"OS o'zini o'zi davolaydi"
"""

import os
import sys
import json
import time
import shutil
import hashlib
import datetime
import subprocess
import threading
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"

HEAL_DIR     = os.path.expanduser("~/.neon_selfheal")
SNAPSHOT_DIR = os.path.join(HEAL_DIR, "snapshots")
LOG_FILE     = os.path.join(HEAL_DIR, "heal.log")

os.makedirs(SNAPSHOT_DIR, exist_ok=True)


# ── Critical system files to protect ─────────────────────────────────────────
PROTECTED_FILES = [
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/hosts",
    "/etc/fstab",
    "/etc/resolv.conf",
    "/etc/ssh/sshd_config",
    "/boot/grub/grub.cfg",
]

# ── Critical processes that must always run ────────────────────────────────────
CRITICAL_PROCESSES = {
    "sshd":    {"restart_cmd": ["systemctl", "restart", "ssh"]},
    "cron":    {"restart_cmd": ["systemctl", "restart", "cron"]},
    "rsyslog": {"restart_cmd": ["systemctl", "restart", "rsyslog"]},
    "ufw":     {"restart_cmd": ["systemctl", "restart", "ufw"]},
}

# ── Known malicious process patterns ────────────────────────────────────────
MALICIOUS_PATTERNS = [
    "xmrig", "minerd", "cryptonight",    # Cryptominers
    "kworker/u", "kthreadd",              # Malicious kthread impostors
    "nc -e", "bash -i", "sh -i",         # Reverse shells
    ".hidden", "/tmp/.", "/dev/shm/",    # Hidden executable paths
]


def run_cmd(cmd: list, timeout: int = 10) -> tuple:
    """Buyruq bajaradi, (stdout, returncode) qaytaradi"""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.returncode
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return "", -1


def neon_log(msg: str, level: str = "INFO"):
    ts = datetime.datetime.now().isoformat()
    line = f"[{ts}] [{level}] {msg}"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line + "\n")
    except OSError:
        pass
    colors = {"INFO": CYAN, "WARN": YELLOW, "ERROR": RED, "HEAL": GREEN, "KILL": MAGENTA}
    color = colors.get(level, RESET)
    print(f"{color}[{level}] {msg}{RESET}")


@dataclass
class FileSnapshot:
    """Fayl backup nusxasi"""
    path:      str
    hash_sha256: str
    backup_path: str
    timestamp: str
    size:      int


class FileIntegrityGuard:
    """Tizim fayllarini himoya qiladi va tiklaydi"""

    def __init__(self):
        self.snapshots: dict[str, FileSnapshot] = {}
        self.db_path = os.path.join(HEAL_DIR, "integrity_db.json")
        self._load_db()

    def _load_db(self):
        if os.path.exists(self.db_path):
            try:
                with open(self.db_path) as f:
                    data = json.load(f)
                for path, info in data.items():
                    self.snapshots[path] = FileSnapshot(**info)
            except (json.JSONDecodeError, TypeError):
                pass

    def _save_db(self):
        try:
            data = {k: vars(v) for k, v in self.snapshots.items()}
            with open(self.db_path, "w") as f:
                json.dump(data, f, indent=2)
        except OSError:
            pass

    def _hash_file(self, path: str) -> str:
        h = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (OSError, PermissionError):
            return "?"

    def backup_file(self, path: str) -> Optional[FileSnapshot]:
        """Faylni backup qiladi"""
        if not os.path.exists(path):
            return None
        try:
            fname = path.replace("/", "_").lstrip("_")
            ts    = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_path = os.path.join(SNAPSHOT_DIR, f"{fname}_{ts}")
            shutil.copy2(path, backup_path)
            h    = self._hash_file(path)
            size = os.path.getsize(path)
            snap = FileSnapshot(
                path=path, hash_sha256=h, backup_path=backup_path,
                timestamp=ts, size=size
            )
            self.snapshots[path] = snap
            self._save_db()
            neon_log(f"Backup: {path} → {backup_path}", "INFO")
            return snap
        except (OSError, PermissionError) as e:
            neon_log(f"Backup xatosi: {path}: {e}", "ERROR")
            return None

    def verify_file(self, path: str) -> tuple:
        """
        Fayl butunligini tekshiradi.
        Returns: (status, detail)
          status: "OK" | "MODIFIED" | "MISSING" | "NOT_MONITORED"
        """
        if path not in self.snapshots:
            return "NOT_MONITORED", "Backup yo'q"
        snap = self.snapshots[path]
        if not os.path.exists(path):
            return "MISSING", "Fayl o'chirilgan"
        current_hash = self._hash_file(path)
        if current_hash != snap.hash_sha256:
            return "MODIFIED", f"Hash o'zgargan: {snap.hash_sha256[:16]}... → {current_hash[:16]}..."
        return "OK", "Butun"

    def restore_file(self, path: str) -> bool:
        """Faylni backup nusxasidan tiklaydi"""
        if path not in self.snapshots:
            neon_log(f"Restore imkonsiz: {path} — backup yo'q", "ERROR")
            return False
        snap = self.snapshots[path]
        if not os.path.exists(snap.backup_path):
            neon_log(f"Backup fayli yo'q: {snap.backup_path}", "ERROR")
            return False
        try:
            # Directory bo'lsa, yaratamiz
            os.makedirs(os.path.dirname(path), exist_ok=True)
            shutil.copy2(snap.backup_path, path)
            neon_log(f"TIKLANDI: {path} ← {snap.backup_path}", "HEAL")
            return True
        except (OSError, PermissionError) as e:
            neon_log(f"Restore xatosi: {path}: {e}", "ERROR")
            return False

    def monitor_cycle(self) -> list:
        """Bir tekshiruv sikli — o'zgargan fayllarni topadi va tiklaydi"""
        violations = []
        for path in self.snapshots:
            status, detail = self.verify_file(path)
            if status == "MODIFIED":
                violations.append((path, status, detail))
                neon_log(f"INTEGRITY BUZILDI: {path} — {detail}", "ERROR")
                # Auto-restore
                restored = self.restore_file(path)
                if restored:
                    neon_log(f"Auto-restore muvaffaqiyatli: {path}", "HEAL")
            elif status == "MISSING":
                violations.append((path, status, detail))
                neon_log(f"FAYL YO'QOLDI: {path}", "ERROR")
                self.restore_file(path)
        return violations


class ProcessGuard:
    """Jarayonlarni kuzatadi va zararlilarni o'chiradi"""

    def scan_processes(self) -> list:
        out, _ = run_cmd(["ps", "aux"])
        processes = []
        for line in out.split("\n")[1:]:
            parts = line.split(None, 10)
            if len(parts) >= 11:
                processes.append({
                    "pid":  parts[1],
                    "user": parts[0],
                    "cpu":  parts[2],
                    "mem":  parts[3],
                    "cmd":  parts[10],
                })
        return processes

    def kill_malicious(self, processes: list) -> list:
        killed = []
        for proc in processes:
            cmd = proc.get("cmd", "")
            for pattern in MALICIOUS_PATTERNS:
                if pattern.lower() in cmd.lower():
                    pid = proc.get("pid", "")
                    neon_log(f"ZARARLI PROCESS O'CHIRILDI: PID={pid} [{cmd[:50]}]", "KILL")
                    run_cmd(["kill", "-9", str(pid)])
                    killed.append(proc)
                    break
        return killed

    def ensure_critical_running(self) -> list:
        """Muhim servislar ishlayotganini tekshiradi"""
        missing = []
        out, _ = run_cmd(["ps", "aux"])
        for svc_name, svc_info in CRITICAL_PROCESSES.items():
            if svc_name not in out:
                missing.append(svc_name)
                neon_log(f"MUHIM SERVIS TO'XTAGAN: {svc_name} — qayta ishga tushirilmoqda", "WARN")
                run_cmd(svc_info["restart_cmd"])
        return missing


class ConfigGuard:
    """Konfiguratsiya fayllarini kuzatadi"""

    def __init__(self):
        self.config_snapshots = {}

    def snapshot_config(self, path: str):
        try:
            with open(path) as f:
                content = f.read()
            self.config_snapshots[path] = hashlib.sha256(content.encode()).hexdigest()
        except (OSError, PermissionError):
            pass

    def check_config(self, path: str) -> bool:
        """True = toza, False = o'zgargan"""
        if path not in self.config_snapshots:
            return True
        try:
            with open(path) as f:
                content = f.read()
            current = hashlib.sha256(content.encode()).hexdigest()
            return current == self.config_snapshots[path]
        except (OSError, PermissionError):
            return False


class SelfHealingCore:
    """Asosiy self-healing orkestrator"""

    def __init__(self):
        self.integrity  = FileIntegrityGuard()
        self.proc_guard = ProcessGuard()
        self.config_guard = ConfigGuard()
        self.heal_count = 0
        self.kill_count = 0
        self.running    = False

    def initialize(self):
        """Himoyani sozlaydi — himoyalanadigan fayllarni backup qiladi"""
        neon_log("Self-Healing Core ishga tushmoqda...", "INFO")
        neon_log(f"Snapshot dir: {SNAPSHOT_DIR}", "INFO")

        backed_up = 0
        for fpath in PROTECTED_FILES:
            if os.path.exists(fpath):
                snap = self.integrity.backup_file(fpath)
                if snap:
                    backed_up += 1
            else:
                neon_log(f"Himoya fayil topilmadi: {fpath}", "WARN")

        neon_log(f"{backed_up}/{len(PROTECTED_FILES)} fayl backup qilindi", "INFO")

        # Config snapshot
        for fpath in ["/etc/hosts", "/etc/resolv.conf", "/etc/sudoers"]:
            if os.path.exists(fpath):
                self.config_guard.snapshot_config(fpath)

        return backed_up

    def run_heal_cycle(self) -> dict:
        """Bitta davolash sikli"""
        report = {
            "timestamp":     datetime.datetime.now().isoformat(),
            "integrity_violations": [],
            "killed_processes":     [],
            "missing_services":     [],
            "config_violations":    [],
            "healed":               False,
        }

        # 1. Integrity check
        violations = self.integrity.monitor_cycle()
        report["integrity_violations"] = [(v[0], v[1]) for v in violations]
        if violations:
            self.heal_count += len(violations)
            report["healed"] = True

        # 2. Malicious process kill
        procs   = self.proc_guard.scan_processes()
        killed  = self.proc_guard.kill_malicious(procs)
        report["killed_processes"] = [p.get("cmd", "")[:50] for p in killed]
        self.kill_count += len(killed)

        # 3. Critical services check
        missing = self.proc_guard.ensure_critical_running()
        report["missing_services"] = missing

        # 4. Config check
        for path in ["/etc/hosts", "/etc/sudoers"]:
            if not self.config_guard.check_config(path):
                report["config_violations"].append(path)
                neon_log(f"CONFIG O'ZGARGAN: {path}", "WARN")

        return report

    def start_daemon(self, interval: int = 30):
        """Background daemon sifatida ishlaydi"""
        self.running = True
        neon_log(f"Daemon ishga tushdi. Interval: {interval}s", "INFO")
        while self.running:
            report = self.run_heal_cycle()
            if any([report["integrity_violations"],
                    report["killed_processes"],
                    report["missing_services"]]):
                neon_log(
                    f"Sikl natijasi: {len(report['integrity_violations'])} tiklandi, "
                    f"{len(report['killed_processes'])} o'chirildi, "
                    f"{len(report['missing_services'])} servis qayta ishga tushirildi",
                    "HEAL"
                )
            time.sleep(interval)

    def display_status(self):
        """Holat paneli"""
        print(f"\n{CYAN}{BOLD}{'═'*60}{RESET}")
        print(f"{CYAN}{BOLD}  🛡 NEONOS SELF-HEALING CORE — STATUS{RESET}")
        print(f"{CYAN}{'═'*60}{RESET}")
        print(f"  {DIM}Himoyalangan fayllar: {len(self.integrity.snapshots)}{RESET}")
        print(f"  {GREEN}Jami davolangan      : {self.heal_count}{RESET}")
        print(f"  {RED}Jami o'chirilgan     : {self.kill_count}{RESET}")
        print(f"  {DIM}Log fayl             : {LOG_FILE}{RESET}")
        print(f"  {DIM}Snapshot dir         : {SNAPSHOT_DIR}{RESET}")

        print(f"\n  {BOLD}[HIMOYALANGAN FAYLLAR]{RESET}")
        for path, snap in list(self.integrity.snapshots.items())[:10]:
            status, detail = self.integrity.verify_file(path)
            color = GREEN if status == "OK" else RED
            print(f"  {color}{'✓' if status == 'OK' else '✗'} {path}{RESET}")
            if status != "OK":
                print(f"    {DIM}{detail}{RESET}")

        print(f"{CYAN}{'═'*60}{RESET}\n")


def main():
    print(f"""
{GREEN}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║   NeonOS Self-Healing System Core                           ║
║   Automatic restore | Process kill | Config guard           ║
╚══════════════════════════════════════════════════════════════╝
{RESET}""")

    import argparse
    parser = argparse.ArgumentParser(description="NeonOS Self-Healing Core")
    parser.add_argument("--init",   action="store_true", help="Himoyani sozla va backup ol")
    parser.add_argument("--check",  action="store_true", help="Bir sikl tekshiruv")
    parser.add_argument("--daemon", action="store_true", help="Daemon sifatida ishlat")
    parser.add_argument("--status", action="store_true", help="Holat ko'rsat")
    parser.add_argument("--interval", type=int, default=30, help="Daemon interval (sek)")
    args = parser.parse_args()

    core = SelfHealingCore()

    if args.init:
        backed = core.initialize()
        neon_log(f"Initsializatsiya tugadi. {backed} fayl himoyalandi.", "HEAL")
        core.display_status()

    elif args.check:
        core._load_existing_snapshots()
        report = core.run_heal_cycle()
        neon_log(f"Tekshiruv tugadi: {json.dumps(report, indent=2)}", "INFO")

    elif args.daemon:
        core.initialize()
        try:
            core.start_daemon(args.interval)
        except KeyboardInterrupt:
            neon_log("Daemon to'xtatildi.", "INFO")

    elif args.status:
        core.display_status()

    else:
        # Demo
        neon_log("Demo rejimida ishlamoqda...", "INFO")
        core.initialize()
        core.display_status()

        print(f"\n{CYAN}[*] Bir sikl tekshiruv o'tkazilmoqda...{RESET}")
        report = core.run_heal_cycle()
        print(f"\n{GREEN}✓ Tekshiruv yakunlandi{RESET}")
        print(f"  {DIM}Integrity violations: {len(report['integrity_violations'])}{RESET}")
        print(f"  {DIM}Killed processes    : {len(report['killed_processes'])}{RESET}")
        print(f"  {DIM}Missing services    : {len(report['missing_services'])}{RESET}")


if __name__ == "__main__":
    main()
