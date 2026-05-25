#!/usr/bin/env python3
"""
NeonOS One-Click Lockdown Mode
Hotkey: Ctrl+Shift+N+L
Bitta buyruq → butun OS maksimal xavfsizlik rejimiga o'tadi.
Internet, USB, yangi processlar, FS himoya — hammasi avtomatik.
"""
import os, sys, json, time, subprocess, signal, argparse
from pathlib import Path
from datetime import datetime
from enum import Enum

VERSION = "2.0.0"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m';    RESET='\033[0m'; MAG='\033[0;35m'

class Level(Enum):
    NORMAL     = 0
    ELEVATED   = 1
    LOCKDOWN   = 2
    EMERGENCY  = 3
    QUARANTINE = 4

LEVELS = {
    Level.NORMAL    : ("NORMAL",     GREEN,  "Standart ish rejimi"),
    Level.ELEVATED  : ("ELEVATED",   YELLOW, "Monitoring kuchaytirilgan"),
    Level.LOCKDOWN  : ("LOCKDOWN",   RED,    "Internet off, USB blocked, trusted apps only"),
    Level.EMERGENCY : ("EMERGENCY",  MAG,    "Faqat critical system tools ishlaydi"),
    Level.QUARANTINE: ("QUARANTINE", RED,    "Butunlay izolyatsiya, read-only FS"),
}

TRUSTED = {
    Level.LOCKDOWN  : {"systemd","bash","sh","python3","sshd","vim","nano","htop","ps"},
    Level.EMERGENCY : {"systemd","bash","sh","python3"},
    Level.QUARANTINE: {"systemd","bash"},
}

STATE_FILE = Path("/tmp/neonos_lockdown_state.json")

class LockdownManager:
    def __init__(self):
        self.level   = Level.NORMAL
        self.history = []
        self.rules   = []
        self._load()

    def _load(self):
        if STATE_FILE.exists():
            try:
                d = json.loads(STATE_FILE.read_text())
                self.level   = Level(d.get("level", 0))
                self.history = d.get("history", [])
            except: pass

    def _save(self):
        STATE_FILE.write_text(json.dumps({
            "level"  : self.level.value,
            "history": self.history[-50:],
            "time"   : datetime.now().isoformat(),
        }, indent=2))

    def _run(self, cmd):
        try: subprocess.run(cmd, shell=True, capture_output=True, timeout=8)
        except: pass

    # ── Network ───────────────────────────────────────────────
    def _block_net(self, lvl: Level):
        if lvl == Level.LOCKDOWN:
            for c in [
                "iptables -P OUTPUT DROP",
                "iptables -A OUTPUT -p tcp --dport 22 -j ACCEPT",
                "iptables -A OUTPUT -p udp --dport 53 -j ACCEPT",
                "iptables -A OUTPUT -o lo -j ACCEPT",
                "iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT",
            ]:
                self._run(c)
            print(f"  {GREEN}[+]{RESET} Network: SSH+DNS only")
        else:
            for c in ["iptables -P INPUT DROP", "iptables -P OUTPUT DROP",
                      "iptables -A INPUT -i lo -j ACCEPT",
                      "iptables -A OUTPUT -o lo -j ACCEPT"]:
                self._run(c)
            print(f"  {RED}[!]{RESET} Network: ALL traffic blocked")

    def _restore_net(self):
        self._run("iptables -F")
        self._run("iptables -P INPUT  ACCEPT")
        self._run("iptables -P OUTPUT ACCEPT")
        self.rules.clear()
        print(f"  {GREEN}[+]{RESET} Network restored")

    # ── USB ───────────────────────────────────────────────────
    def _block_usb(self, block=True):
        if block:
            self._run("modprobe -r usb_storage 2>/dev/null || true")
            try:
                rule = 'ACTION=="add",SUBSYSTEM=="usb",RUN+="/bin/sh -c \'echo 0 > /sys/$devpath/authorized\'"'
                Path("/tmp/99-neon-block.rules").write_text(rule)
                self._run("cp /tmp/99-neon-block.rules /etc/udev/rules.d/ 2>/dev/null || true")
                self._run("udevadm control --reload-rules 2>/dev/null || true")
            except: pass
            print(f"  {GREEN}[+]{RESET} USB blocked")
        else:
            self._run("rm -f /etc/udev/rules.d/99-neon-block.rules 2>/dev/null || true")
            self._run("udevadm control --reload-rules 2>/dev/null || true")
            self._run("modprobe usb_storage 2>/dev/null || true")
            print(f"  {GREEN}[+]{RESET} USB unblocked")

    # ── Processes ─────────────────────────────────────────────
    def _kill_untrusted(self, lvl: Level):
        trusted = TRUSTED.get(lvl, set())
        killed  = []
        proc    = Path("/proc")
        if not proc.exists():
            print(f"  {YELLOW}[SIM]{RESET} Would terminate untrusted processes")
            return []
        for p in proc.iterdir():
            if not p.name.isdigit(): continue
            try:
                pid  = int(p.name)
                if pid <= 2 or pid == os.getpid(): continue
                comm = (p/"comm").read_text().strip()
                if comm not in trusted:
                    try:
                        os.kill(pid, signal.SIGTERM)
                        killed.append(f"{comm}({pid})")
                    except: pass
            except: pass
        print(f"  {YELLOW}[!]{RESET} Terminated {len(killed)} untrusted processes")
        return killed

    # ── Filesystem ────────────────────────────────────────────
    def _protect_fs(self, lvl: Level):
        if lvl == Level.QUARANTINE:
            self._run("mount -o remount,ro / 2>/dev/null || true")
            print(f"  {GREEN}[+]{RESET} Root FS → read-only")
        else:
            for d in ["/etc", "/bin", "/sbin", "/usr/bin", "/boot"]:
                self._run(f"chattr +i -R {d} 2>/dev/null || true")
            print(f"  {GREEN}[+]{RESET} Critical dirs write-protected")

    def _unprotect_fs(self):
        for d in ["/etc", "/bin", "/sbin", "/usr/bin", "/boot"]:
            self._run(f"chattr -i -R {d} 2>/dev/null || true")
        self._run("mount -o remount,rw / 2>/dev/null || true")
        print(f"  {GREEN}[+]{RESET} FS protections removed")

    # ── Main ──────────────────────────────────────────────────
    def activate(self, lvl: Level, reason="manual"):
        name, color, desc = LEVELS[lvl]
        old = self.level; self.level = lvl
        icons = {Level.LOCKDOWN:"🔐", Level.EMERGENCY:"🚨",
                 Level.QUARANTINE:"☣ ", Level.NORMAL:"🔓", Level.ELEVATED:"⚠ "}

        print(f"\n{BOLD}{color}{'═'*62}{RESET}")
        print(f"{BOLD}{color}  {icons.get(lvl,'•')} {name} MODE{RESET}")
        print(f"{color}  {desc}{RESET}")
        print(f"  Reason  : {reason}")
        print(f"  Time    : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{BOLD}{color}{'═'*62}{RESET}\n")

        if lvl == Level.NORMAL:
            self._restore_net()
            self._block_usb(False)
            self._unprotect_fs()
        else:
            if lvl.value >= Level.LOCKDOWN.value:
                self._block_net(lvl)
                self._block_usb(True)
            if lvl.value >= Level.EMERGENCY.value:
                self._kill_untrusted(lvl)
            if lvl.value >= Level.LOCKDOWN.value:
                self._protect_fs(lvl)

        self.history.append({
            "time"  : datetime.now().isoformat(),
            "action": name,
            "from"  : old.name,
            "reason": reason,
        })
        self._save()
        print(f"\n  {GREEN}{BOLD}✓ {name} active{RESET}")
        if lvl != Level.NORMAL:
            print(f"  Deactivate: python3 lockdown_mode.py deactivate\n")

    def status(self):
        lvl = self.level
        name, color, desc = LEVELS[lvl]
        print(f"\n{BOLD}{'═'*52}{RESET}")
        print(f"  NeonOS Lockdown Status")
        print(f"{'─'*52}")
        print(f"  Mode   : {color}{BOLD}{name}{RESET}")
        print(f"  Detail : {desc}")
        print(f"  Rules  : {len(self.rules)} active")
        print(f"\n  History (last 5):")
        for h in self.history[-5:]:
            print(f"    [{h['time'][11:19]}] {h['action']} ← {h.get('from','')} ({h.get('reason','')})")
        print()


def main():
    ap = argparse.ArgumentParser(description=f"NeonOS One-Click Lockdown Mode v{VERSION}",
        epilog="Hotkeys: Ctrl+Shift+N+L=lockdown  +E=emergency  +U=unlock  +S=scan")
    ap.add_argument("command", nargs='?', default="status",
                    choices=["lockdown","emergency","quarantine","elevated",
                             "deactivate","status","demo"])
    ap.add_argument("--reason", default="manual")
    ap.add_argument("--force",  action="store_true")
    a   = ap.parse_args()
    mgr = LockdownManager()

    cmd_map = {
        "lockdown"  : Level.LOCKDOWN,
        "emergency" : Level.EMERGENCY,
        "quarantine": Level.QUARANTINE,
        "elevated"  : Level.ELEVATED,
        "deactivate": Level.NORMAL,
    }

    if a.command == "status":
        mgr.status()
    elif a.command == "demo":
        print(f"{BOLD}{CYAN}NeonOS Lockdown Levels:{RESET}")
        for lvl, (name, color, desc) in LEVELS.items():
            print(f"  {color}[{lvl.value}] {name:12}{RESET} {desc}")
        print(f"\n{BOLD}NeonOS Hotkeys (Ctrl+Shift+N + ...):{RESET}")
        for k, v in [("L","LOCKDOWN"),("E","EMERGENCY"),("U","UNLOCK"),
                     ("S","SYSTEM SCAN"),("M","MONITOR"),("T","TRAFFIC"),
                     ("K","KILL SUSPICIOUS"),("B","BLOCK NETWORK"),("R","RESTORE")]:
            print(f"  {CYAN}+{k}{RESET} → {v}")
    elif a.command in cmd_map:
        target = cmd_map[a.command]
        if target.value >= Level.LOCKDOWN.value and not a.force:
            print(f"{YELLOW}[!] This will restrict system access. Continue? (yes/no):{RESET} ", end="")
            if input().strip().lower() not in ("yes", "y"):
                print("Cancelled."); return
        mgr.activate(target, reason=a.reason)
    else:
        ap.print_help()

if __name__ == "__main__": main()
