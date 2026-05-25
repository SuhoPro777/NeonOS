#!/usr/bin/env python3
"""
NeonOS Global Hotkey Daemon v1.0
===================================
Barcha NeonOS xavfsizlik hotkey'larini boshqaradi.
Standard OS hotkeys + NeonOS maxsus kombinatsiyalar.

NeonOS Hotkey Layout:
  Ctrl+Shift+N = NeonOS Security Namespace
  + L → Lockdown Mode
  + U → Unlock
  + E → Emergency Mode
  + S → Full System Scan
  + M → Live Activity Monitor
  + P → Process Viewer
  + T → Network Traffic
  + C → Current App Scan
  + F → File Security Check
  + K → Kill Suspicious Process
  + B → Block Network
  + R → Restore System
"""
import os, sys, json, time, subprocess, threading, argparse
from pathlib import Path
from datetime import datetime

VERSION = "1.0.0"
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
CYAN='\033[0;36m'; BOLD='\033[1m';    RESET='\033[0m'

# ── Standard OS hotkeys (reference) ────────────────────────
STANDARD_HOTKEYS = {
    # File operations (universal)
    "Ctrl+C"          : ("Copy",                  "universal"),
    "Ctrl+V"          : ("Paste",                 "universal"),
    "Ctrl+X"          : ("Cut",                   "universal"),
    "Ctrl+Z"          : ("Undo",                  "universal"),
    "Ctrl+Y"          : ("Redo",                  "universal"),
    "Ctrl+A"          : ("Select All",            "universal"),
    "Ctrl+N"          : ("New",                   "universal"),
    "Ctrl+O"          : ("Open",                  "universal"),
    "Ctrl+S"          : ("Save",                  "universal"),
    "Ctrl+Shift+S"    : ("Save As",               "universal"),
    "Ctrl+P"          : ("Print",                 "universal"),
    "Ctrl+F"          : ("Find",                  "universal"),
    "Ctrl+W"          : ("Close Tab/Window",      "universal"),
    "Ctrl+T"          : ("New Tab",               "browser"),
    "Ctrl+Tab"        : ("Next Tab",              "browser"),
    "Ctrl+Shift+Tab"  : ("Previous Tab",          "browser"),
    # OS level
    "Alt+Tab"         : ("Switch App",            "os"),
    "Alt+F4"          : ("Close App",             "os"),
    "Ctrl+Shift+Esc"  : ("Task Manager",          "os"),
    "Super"           : ("Start Menu / Launcher", "os"),
    "Super+D"         : ("Show Desktop",          "os"),
    "Super+L"         : ("Lock Screen",           "os"),
    "F2"              : ("Rename",                "universal"),
    "F5"              : ("Refresh",               "universal"),
    "F11"             : ("Fullscreen",            "universal"),
    "Delete"          : ("Delete",                "universal"),
    "Ctrl+Shift+I"    : ("Developer Tools",       "browser"),
}

# ── NeonOS Security Hotkeys ─────────────────────────────────
NEON_HOTKEYS = {
    # Namespace: Ctrl+Shift+N + key
    "L" : {
        "action"     : "lockdown",
        "description": "🔐 Activate LOCKDOWN Mode",
        "command"    : "python3 {neon_dir}/system/lockdown/lockdown_mode.py lockdown --force",
        "confirm"    : True,
        "level"      : "SECURITY",
    },
    "U" : {
        "action"     : "unlock",
        "description": "🔓 Deactivate lockdown",
        "command"    : "python3 {neon_dir}/system/lockdown/lockdown_mode.py deactivate --force",
        "confirm"    : False,
        "level"      : "SECURITY",
    },
    "E" : {
        "action"     : "emergency",
        "description": "🚨 EMERGENCY Mode",
        "command"    : "python3 {neon_dir}/system/lockdown/lockdown_mode.py emergency --force",
        "confirm"    : True,
        "level"      : "CRITICAL",
    },
    "S" : {
        "action"     : "scan",
        "description": "🔍 Full System Scan",
        "command"    : "python3 {neon_dir}/system/file_check/instant_file_check.py / -r",
        "confirm"    : False,
        "level"      : "INFO",
    },
    "M" : {
        "action"     : "monitor",
        "description": "📊 Live Activity Monitor",
        "command"    : "python3 {neon_dir}/system/activity_radar/live_activity_radar.py",
        "confirm"    : False,
        "level"      : "INFO",
    },
    "P" : {
        "action"     : "processes",
        "description": "📈 Process Behavior Viewer",
        "command"    : "python3 {neon_dir}/system/behavior_ai/behavior_engine.py --once",
        "confirm"    : False,
        "level"      : "INFO",
    },
    "T" : {
        "action"     : "traffic",
        "description": "🌐 Network Traffic Monitor",
        "command"    : "python3 {neon_dir}/system/threat_map/live_threat_map.py",
        "confirm"    : False,
        "level"      : "INFO",
    },
    "C" : {
        "action"     : "app_scan",
        "description": "🔎 Current App Trust Scan",
        "command"    : "python3 {neon_dir}/system/trust_score/app_trust_score.py scan",
        "confirm"    : False,
        "level"      : "INFO",
    },
    "F" : {
        "action"     : "file_check",
        "description": "📁 Instant File Security Check",
        "command"    : "python3 {neon_dir}/system/file_check/instant_file_check.py",
        "confirm"    : False,
        "level"      : "INFO",
    },
    "K" : {
        "action"     : "kill",
        "description": "🛑 Kill Suspicious Processes",
        "command"    : "python3 {neon_dir}/system/behavior_ai/behavior_engine.py --once -o /tmp/behavior.json && python3 {neon_dir}/system/self_healing/self_healing.py auto",
        "confirm"    : True,
        "level"      : "SECURITY",
    },
    "B" : {
        "action"     : "block_net",
        "description": "🚫 Block All Network",
        "command"    : "python3 {neon_dir}/system/lockdown/lockdown_mode.py lockdown --reason 'Manual network block' --force",
        "confirm"    : True,
        "level"      : "SECURITY",
    },
    "R" : {
        "action"     : "restore",
        "description": "🔄 Restore System",
        "command"    : "python3 {neon_dir}/system/self_healing/self_healing.py auto",
        "confirm"    : False,
        "level"      : "SECURITY",
    },
}

class HotkeyDaemon:
    def __init__(self, neon_dir: str, dry_run=False):
        self.neon_dir  = neon_dir
        self.dry_run   = dry_run
        self.log       = []
        self.running   = False
        self.log_file  = Path("/tmp/neonos_hotkeys.log")

    def _log(self, action, detail, level="INFO"):
        entry = {"time": datetime.now().isoformat(),
                 "action": action, "detail": detail, "level": level}
        self.log.append(entry)
        c = CYAN if level=="INFO" else(YELLOW if level=="SECURITY" else RED)
        print(f"  [{datetime.now().strftime('%H:%M:%S')}] {c}[{level:8}]{RESET} {action}: {detail}")
        with open(self.log_file, 'a') as f:
            f.write(json.dumps(entry) + '\n')

    def execute_action(self, key: str) -> bool:
        hotkey = NEON_HOTKEYS.get(key.upper())
        if not hotkey:
            print(f"{YELLOW}[!] Unknown hotkey: N+{key}{RESET}")
            return False

        desc = hotkey["description"]
        cmd  = hotkey["command"].replace("{neon_dir}", self.neon_dir)

        print(f"\n{BOLD}{CYAN}Executing: {desc}{RESET}")
        self._log(hotkey["action"], desc, hotkey["level"])

        if hotkey.get("confirm") and not self.dry_run:
            print(f"{YELLOW}  Confirm? (y/n): {RESET}", end="")
            if input().strip().lower() not in ("y", "yes"):
                print("  Cancelled."); return False

        if self.dry_run:
            print(f"  {CYAN}[DRY RUN]{RESET} Would execute: {cmd[:80]}")
            return True

        try:
            subprocess.Popen(cmd, shell=True)
            return True
        except Exception as e:
            print(f"{RED}[-] Error: {e}{RESET}")
            return False

    def print_hotkey_map(self):
        print(f"\n{BOLD}{CYAN}{'═'*65}{RESET}")
        print(f"  NeonOS Hotkey Map v{VERSION}")
        print(f"{'═'*65}\n")

        print(f"  {BOLD}Standard OS Hotkeys (unchanged):{RESET}")
        print(f"  {'HOTKEY':<25} {'ACTION':<30} {'SCOPE'}")
        print(f"  {'-'*62}")
        for hk, (action, scope) in list(STANDARD_HOTKEYS.items())[:15]:
            print(f"  {CYAN}{hk:<25}{RESET} {action:<30} {scope}")

        print(f"\n  {BOLD}NeonOS Security Hotkeys (Ctrl+Shift+N + ...):{RESET}")
        print(f"  {'KEY':<8} {'ACTION':<35} {'LEVEL'}")
        print(f"  {'-'*62}")
        for key, info in NEON_HOTKEYS.items():
            level = info["level"]
            c = RED if level=="CRITICAL" else(YELLOW if level=="SECURITY" else GREEN)
            print(f"  {CYAN}+{key:<7}{RESET} {info['description']:<35} {c}{level}{RESET}")

        print(f"\n  {BOLD}Special NeonOS Combos:{RESET}")
        print(f"  {CYAN}Hold  Ctrl+Shift+N{RESET}    → Quick Security Panel")
        print(f"  {CYAN}Double Ctrl+Shift+N{RESET}   → Emergency Lockdown")
        print(f"  {CYAN}Triple Ctrl+Shift+N{RESET}   → Full System Scan + Report")
        print()

    def interactive_mode(self):
        """Interactive terminal hotkey simulator"""
        self.running = True
        print(f"\n{BOLD}{CYAN}{'═'*60}{RESET}")
        print(f"  NeonOS Hotkey Daemon v{VERSION}")
        print(f"  Interactive Mode — Ctrl+Shift+N simulation")
        print(f"  Type key letter (L/U/E/S/M/P/T/C/F/K/B/R)")
        print(f"  '?' for help  |  'q' to quit")
        print(f"{BOLD}{CYAN}{'═'*60}{RESET}\n")

        while self.running:
            try:
                print(f"{BOLD}{CYAN}NeonOS>{RESET} ", end="", flush=True)
                key = input().strip().upper()

                if not key:           continue
                if key == 'Q':        break
                if key in ('?','H'): self.print_hotkey_map(); continue
                if key == 'LOG':
                    for e in self.log[-10:]:
                        print(f"  [{e['time'][11:19]}] {e['action']}: {e['detail']}")
                    continue

                self.execute_action(key)

            except (KeyboardInterrupt, EOFError):
                break

        print(f"\n{GREEN}[+] Hotkey daemon stopped{RESET}")

    def run_as_daemon(self):
        """Run as background daemon using pynput if available"""
        try:
            from pynput import keyboard

            COMBO_KEYS = {keyboard.Key.ctrl_l, keyboard.Key.shift,
                          keyboard.Key.ctrl_r}
            NEON_KEY = 'n'
            pressed  = set()
            neon_mode = False

            def on_press(key):
                nonlocal neon_mode
                pressed.add(key)

                # Check Ctrl+Shift+N
                ctrl  = any(k in pressed for k in [keyboard.Key.ctrl_l,
                                                    keyboard.Key.ctrl_r])
                shift = keyboard.Key.shift in pressed or keyboard.Key.shift_l in pressed
                try:
                    char = key.char.lower() if hasattr(key,'char') and key.char else ""
                except: char = ""

                if ctrl and shift and char == 'n':
                    neon_mode = True
                    self._log("NEON_MODE", "Ctrl+Shift+N activated")
                    return

                if neon_mode and char and char.upper() in NEON_HOTKEYS:
                    self.execute_action(char.upper())
                    neon_mode = False

            def on_release(key):
                nonlocal neon_mode
                pressed.discard(key)
                if key in (keyboard.Key.ctrl_l, keyboard.Key.ctrl_r,
                           keyboard.Key.shift, keyboard.Key.shift_l):
                    neon_mode = False

            self._log("DAEMON", "Started (pynput mode)", "INFO")
            with keyboard.Listener(on_press=on_press, on_release=on_release) as listener:
                listener.join()

        except ImportError:
            print(f"{YELLOW}[!] pynput not installed. Using interactive mode.{RESET}")
            print(f"    Install: pip3 install pynput")
            self.interactive_mode()


def main():
    ap = argparse.ArgumentParser(description=f"NeonOS Hotkey Daemon v{VERSION}",
        epilog="Run as daemon or interactive mode for terminal-based hotkeys")
    ap.add_argument("command", nargs='?', default="interactive",
                    choices=["interactive","daemon","map","exec","list"])
    ap.add_argument("--key",     help="Execute specific hotkey (for 'exec' command)")
    ap.add_argument("--neon-dir",default=str(Path(__file__).parent.parent.parent),
                    help="NeonOS root directory")
    ap.add_argument("--dry-run", action="store_true", help="Don't actually execute")
    a = ap.parse_args()

    daemon = HotkeyDaemon(neon_dir=a.neon_dir, dry_run=a.dry_run)

    if a.command == "map":
        daemon.print_hotkey_map()
    elif a.command == "interactive":
        daemon.interactive_mode()
    elif a.command == "daemon":
        daemon.run_as_daemon()
    elif a.command == "exec" and a.key:
        daemon.execute_action(a.key)
    elif a.command == "list":
        print(f"{BOLD}NeonOS Hotkeys (Ctrl+Shift+N + ...):{RESET}")
        for k, info in NEON_HOTKEYS.items():
            print(f"  +{k}  {info['description']}")
    else:
        daemon.print_hotkey_map()
        print(f"{CYAN}Commands: interactive | daemon | map | exec --key L{RESET}")

if __name__ == "__main__": main()
