#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════════════╗
║           NeonOS PRO Security Hotkey System v1.0                 ║
║           Ctrl+Alt+N  →  Advanced Security Control Panel         ║
╚══════════════════════════════════════════════════════════════════╝

HOTKEY MAP:
  Ctrl+Alt+N          → Open PRO Security Panel
  Ctrl+Alt+N + D      → Deep Analysis Mode
  Ctrl+Alt+N + B      → Behavior Trace
  Ctrl+Alt+N + I      → Network Intercept
  Ctrl+Alt+N + M      → Memory Scan
  Ctrl+Alt+N + S      → Sandbox Launch
  Ctrl+Alt+N + K      → Hard Kill Mode  (requires confirm)
  Ctrl+Alt+N + R      → Raw System View
  Ctrl+Alt+N + L      → Log Dump

  Hold Ctrl+Alt+N 2s  → Advanced Panel
  Sequence: 1=scan  2=network  3=sandbox
"""

import os, sys, time, json, subprocess, threading, signal
from datetime import datetime
from pathlib import Path

# ── Colors ────────────────────────────────────────────────────────
C  = "\033[96m"    # cyan
M  = "\033[95m"    # magenta
G  = "\033[92m"    # green
Y  = "\033[93m"    # yellow
R  = "\033[91m"    # red
B  = "\033[1m"     # bold
DIM= "\033[2m"
RST= "\033[0m"
BOX= "\033[38;2;0;200;255m"

VERSION     = "1.0.0"
LOG_DIR     = os.path.expanduser("~/.neon_pro_hotkeys")
LOG_FILE    = os.path.join(LOG_DIR, "hotkey_actions.log")
SEQUENCE    = {"1": "scan", "2": "network", "3": "sandbox"}

os.makedirs(LOG_DIR, exist_ok=True)


# ─────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────

def ts() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def log(action: str, detail: str = ""):
    with open(LOG_FILE, "a") as f:
        f.write(f"[{ts()}] {action}: {detail}\n")

def run(cmd: str, timeout: int = 10) -> str:
    try:
        return subprocess.check_output(
            cmd, shell=True, timeout=timeout,
            stderr=subprocess.DEVNULL
        ).decode().strip()
    except Exception:
        return ""

def banner(title: str):
    width = 62
    print(f"\n{BOX}╔{'═'*width}╗{RST}")
    print(f"{BOX}║{B}{'  ' + title:<{width}}{RST}{BOX}║{RST}")
    print(f"{BOX}╚{'═'*width}╝{RST}")

def section(label: str):
    print(f"\n{M}{B}▶ {label}{RST}")
    print(f"{DIM}{'─'*50}{RST}")

def confirm(prompt: str) -> bool:
    ans = input(f"\n{Y}⚠  {prompt} [y/N]: {RST}").strip().lower()
    return ans == "y"


# ─────────────────────────────────────────────────────────────────
# PRO Actions
# ─────────────────────────────────────────────────────────────────

class ProActions:

    # ── D: Deep Analysis Mode ─────────────────────────────────────
    @staticmethod
    def deep_analysis():
        banner("DEEP ANALYSIS MODE  [Ctrl+Alt+N+D]")
        log("DEEP_ANALYSIS", "started")

        section("Process Monitoring (Top 15 by CPU)")
        procs = run("ps aux --sort=-%cpu | head -16")
        print(f"{C}{procs}{RST}")

        section("Open Network Connections")
        nets = run("ss -tulnp 2>/dev/null || netstat -tulnp 2>/dev/null")
        print(f"{G}{nets[:1500]}{RST}")

        section("Recent System Logs")
        logs = run("journalctl -n 20 --no-pager 2>/dev/null || tail -20 /var/log/syslog 2>/dev/null")
        print(f"{DIM}{logs[:1000]}{RST}")

        section("Disk Activity")
        disk = run("iostat -x 1 1 2>/dev/null || df -h")
        print(f"{C}{disk}{RST}")

        dump_path = os.path.join(LOG_DIR, f"deep_analysis_{datetime.now():%Y%m%d_%H%M%S}.log")
        with open(dump_path, "w") as f:
            f.write(f"=== NeonOS Deep Analysis [{ts()}] ===\n\n")
            f.write(f"PROCESSES:\n{procs}\n\nNETWORK:\n{nets}\n\nLOGS:\n{logs}\n\nDISK:\n{disk}\n")
        print(f"\n{G}✔ Log saved → {dump_path}{RST}")
        log("DEEP_ANALYSIS", f"completed → {dump_path}")

    # ── B: Behavior Trace ─────────────────────────────────────────
    @staticmethod
    def behavior_trace():
        banner("BEHAVIOR TRACE  [Ctrl+Alt+N+B]")
        log("BEHAVIOR_TRACE", "started")

        section("Step-by-Step Process Activity")
        # Syscall-level tracing hint
        pid_input = input(f"  {C}Enter PID to trace (or ENTER for all): {RST}").strip()

        if pid_input:
            print(f"{Y}Tracing PID {pid_input} — Ctrl+C to stop{RST}\n")
            try:
                cmd = f"strace -p {pid_input} -e trace=file,network,process -f 2>&1 | head -60"
                output = run(cmd, timeout=8)
                print(f"{C}{output or '[no strace output — may need root]'}{RST}")
            except KeyboardInterrupt:
                pass
        else:
            print(f"{Y}Scanning active process open files…{RST}")
            output = run("lsof -n -P 2>/dev/null | head -40")
            print(f"{C}{output}{RST}")

        section("Recent File Access Events")
        facc = run("find /tmp /var/tmp /dev/shm -newer /proc/1 -type f 2>/dev/null | head -20")
        print(f"{G}{facc or '  (none)'}{RST}")

        section("Suspicious Cron / Startup Entries")
        crons = run("crontab -l 2>/dev/null; ls /etc/cron* 2>/dev/null; ls ~/.config/autostart 2>/dev/null")
        print(f"{DIM}{crons or '  (nothing unusual found)'}{RST}")

        log("BEHAVIOR_TRACE", f"pid={pid_input or 'all'}")

    # ── I: Network Intercept ──────────────────────────────────────
    @staticmethod
    def network_intercept():
        banner("NETWORK INTERCEPT  [Ctrl+Alt+N+I]")
        log("NETWORK_INTERCEPT", "started")

        section("Real-Time Connection Table")
        conns = run("ss -tulnp")
        print(f"{C}{conns}{RST}")

        section("Active TCP States")
        tcp = run("ss -tan | awk '{print $1}' | sort | uniq -c | sort -rn")
        print(f"{G}{tcp}{RST}")

        section("DNS Cache / Recent Lookups")
        dns = run("cat /etc/resolv.conf; systemd-resolve --statistics 2>/dev/null | head -20")
        print(f"{DIM}{dns[:800]}{RST}")

        section("Suspicious Outbound Ports (non-standard)")
        suspicious = run(
            "ss -tnp | awk '$4 !~ /:80$|:443$|:53$|:22$/ && /ESTAB/ {print}' 2>/dev/null | head -20"
        )
        print(f"{Y}{suspicious or '  None detected'}{RST}")

        print(f"\n{G}Tip: run 'tcpdump -i any -n' for full packet capture{RST}")
        log("NETWORK_INTERCEPT", "completed")

    # ── M: Memory Scan ────────────────────────────────────────────
    @staticmethod
    def memory_scan():
        banner("MEMORY SCAN  [Ctrl+Alt+N+M]")
        log("MEMORY_SCAN", "started")

        section("RAM Usage Overview")
        mem = run("free -h")
        print(f"{C}{mem}{RST}")

        section("Top Memory-Consuming Processes")
        topmem = run("ps aux --sort=-%mem | head -15")
        print(f"{G}{topmem}{RST}")

        section("Shared Memory Segments (SHM)")
        shm = run("ipcs -m 2>/dev/null | head -20")
        print(f"{DIM}{shm or '  (none)'}{RST}")

        section("Suspicious /dev/shm Files")
        shm_files = run("ls -la /dev/shm/ 2>/dev/null")
        print(f"{Y}{shm_files or '  /dev/shm is empty'}{RST}")

        section("Memory Maps of Init Process")
        maps = run("cat /proc/1/maps 2>/dev/null | head -20")
        print(f"{DIM}{maps or '  (no access — need root)'}{RST}")

        log("MEMORY_SCAN", "completed")

    # ── S: Sandbox Launch ─────────────────────────────────────────
    @staticmethod
    def sandbox_launch():
        banner("SANDBOX LAUNCH  [Ctrl+Alt+N+S]")
        log("SANDBOX_LAUNCH", "started")

        app = input(f"  {C}Enter app/command to sandbox: {RST}").strip()
        if not app:
            print(f"{R}  No app specified.{RST}")
            return

        print(f"\n{Y}Launching '{app}' in isolated namespace sandbox…{RST}")

        # Minimal Linux namespace sandbox (no root required for user namespaces)
        sandbox_cmd = (
            f"unshare --user --pid --net --mount --fork --map-root-user "
            f"--mount-proc sh -c '{app}' 2>&1"
        )
        try:
            result = run(sandbox_cmd, timeout=30)
            print(f"\n{G}── Sandbox Output ──{RST}")
            print(result or "  (no output)")
        except Exception as e:
            print(f"{R}  Sandbox error: {e}{RST}")

        log("SANDBOX_LAUNCH", f"app={app}")

    # ── K: Hard Kill Mode ─────────────────────────────────────────
    @staticmethod
    def hard_kill():
        banner("HARD KILL MODE  [Ctrl+Alt+N+K]")
        log("HARD_KILL", "invoked")

        section("Running Processes")
        procs = run("ps aux --sort=pid | head -30")
        print(f"{C}{procs}{RST}")

        pid = input(f"\n  {Y}Enter PID to force-kill: {RST}").strip()
        if not pid.isdigit():
            print(f"{R}  Invalid PID.{RST}")
            return

        pname = run(f"ps -p {pid} -o comm= 2>/dev/null")
        if not pname:
            print(f"{R}  PID {pid} not found.{RST}")
            return

        if not confirm(f"Force-kill PID {pid} ({pname})?"):
            print(f"{Y}  Cancelled.{RST}")
            log("HARD_KILL", f"cancelled pid={pid}")
            return

        result = run(f"kill -9 {pid} 2>&1")
        print(f"{G}  ✔ SIGKILL sent to PID {pid} ({pname}){RST}")
        log("HARD_KILL", f"killed pid={pid} name={pname}")

    # ── R: Raw System View ────────────────────────────────────────
    @staticmethod
    def raw_system_view():
        banner("RAW SYSTEM VIEW  [Ctrl+Alt+N+R]")
        log("RAW_SYSTEM_VIEW", "started")

        section("Kernel / OS Info")
        print(f"{C}{run('uname -a')}{RST}")
        print(f"{C}{run('cat /etc/os-release 2>/dev/null | head -6')}{RST}")

        section("CPU Info")
        print(f"{G}{run('lscpu | head -20')}{RST}")

        section("Kernel Boot Parameters")
        print(f"{DIM}{run('cat /proc/cmdline')}{RST}")

        section("Loaded Kernel Modules")
        mods = run("lsmod | head -20")
        print(f"{DIM}{mods}{RST}")

        section("Block Devices")
        print(f"{C}{run('lsblk 2>/dev/null')}{RST}")

        section("SUID Binaries (security-sensitive)")
        suid = run("find /usr/bin /usr/sbin /bin /sbin -perm -4000 2>/dev/null")
        print(f"{Y}{suid or '  (none found in standard paths)'}{RST}")

        log("RAW_SYSTEM_VIEW", "completed")

    # ── L: Log Dump ───────────────────────────────────────────────
    @staticmethod
    def log_dump():
        banner("LOG DUMP  [Ctrl+Alt+N+L]")
        log("LOG_DUMP", "started")

        dump_file = os.path.join(LOG_DIR, f"full_log_dump_{datetime.now():%Y%m%d_%H%M%S}.txt")

        sections = {
            "Auth Log": "tail -100 /var/log/auth.log 2>/dev/null",
            "Syslog": "tail -100 /var/log/syslog 2>/dev/null || journalctl -n 100 --no-pager 2>/dev/null",
            "Kernel Log": "dmesg | tail -80",
            "Neon ProHotkey Log": f"cat {LOG_FILE} 2>/dev/null || echo '(empty)'",
            "Failed Logins": "lastb 2>/dev/null | head -20 || echo '(not available)'",
            "Logged-In Users History": "last | head -20",
        }

        with open(dump_file, "w") as f:
            f.write(f"=== NeonOS Full Log Dump [{ts()}] ===\n\n")
            for name, cmd in sections.items():
                section(name)
                output = run(cmd)
                print(f"{DIM}{output[:500]}{RST}")
                f.write(f"\n{'='*50}\n{name}\n{'='*50}\n{output}\n")

        print(f"\n{G}✔ Full log dump → {dump_file}{RST}")
        log("LOG_DUMP", f"saved → {dump_file}")


# ─────────────────────────────────────────────────────────────────
# Main PRO Panel
# ─────────────────────────────────────────────────────────────────

MENU = [
    ("D", "Deep Analysis Mode",   "deep_analysis"),
    ("B", "Behavior Trace",       "behavior_trace"),
    ("I", "Network Intercept",    "network_intercept"),
    ("M", "Memory Scan",          "memory_scan"),
    ("S", "Sandbox Launch",       "sandbox_launch"),
    ("K", "Hard Kill Mode",       "hard_kill"),
    ("R", "Raw System View",      "raw_system_view"),
    ("L", "Log Dump",             "log_dump"),
]

SEQUENCE_MENU = [
    ("1", "NeoNetScanner (network scan)"),
    ("2", "LiveTraffic Inspector (network intercept)"),
    ("3", "Sandbox Launch"),
]

def show_menu():
    banner(f"NeonOS PRO Security Panel  v{VERSION}")
    print(f"  {DIM}Triggered by: Ctrl+Alt+N{RST}\n")
    for key, label, _ in MENU:
        print(f"  {M}[{key}]{RST}  {label}")
    print(f"\n  {DIM}Sequence mode:{RST}")
    for k, lbl in SEQUENCE_MENU:
        print(f"  {DIM}[{k}]{RST}  {DIM}{lbl}{RST}")
    print(f"\n  {DIM}[Q]{RST}  Quit")
    print()

def advanced_panel():
    banner("ADVANCED PANEL  (2-second hold detected)")
    print(f"  {DIM}All engines accessible. Select operation:{RST}\n")
    for key, label, _ in MENU:
        print(f"  {M}[{key}]{RST}  {label}")
    print(f"\n  {DIM}[A]{RST}  Run ALL engines (full system report)")
    print(f"  {DIM}[Q]{RST}  Back")

    choice = input(f"\n  {C}Choice: {RST}").strip().upper()
    actions = ProActions()

    if choice == "A":
        for _, _, method in MENU:
            getattr(actions, method)()
            time.sleep(0.5)
    elif choice == "Q":
        return
    else:
        dispatch(choice)

def dispatch(key: str):
    actions = ProActions()
    mapping = {k: method for k, _, method in MENU}
    method = mapping.get(key.upper())
    if method:
        getattr(actions, method)()
    else:
        print(f"{R}  Unknown key: {key}{RST}")

def sequence_mode(key: str):
    """Terminal-style sequence control: after Ctrl+Alt+N press 1/2/3"""
    actions = ProActions()
    if key == "1":
        banner("SEQUENCE → scan")
        actions.deep_analysis()
    elif key == "2":
        banner("SEQUENCE → network")
        actions.network_intercept()
    elif key == "3":
        banner("SEQUENCE → sandbox")
        actions.sandbox_launch()
    else:
        print(f"{R}  Unknown sequence key: {key}{RST}")

def main():
    import argparse
    parser = argparse.ArgumentParser(
        description="NeonOS PRO Security Hotkey System"
    )
    parser.add_argument("action", nargs="?", help="Action key: D/B/I/M/S/K/R/L or 1/2/3")
    parser.add_argument("--advanced", action="store_true", help="Open advanced panel (2s hold)")
    args = parser.parse_args()

    if args.advanced:
        advanced_panel()
        return

    if args.action:
        key = args.action.strip().upper()
        if key in ("1", "2", "3"):
            sequence_mode(key)
        else:
            dispatch(key)
        return

    # Interactive menu
    show_menu()
    while True:
        try:
            choice = input(f"  {C}PRO> {RST}").strip().upper()
        except (KeyboardInterrupt, EOFError):
            print(f"\n{DIM}Exiting PRO panel.{RST}")
            break

        if not choice:
            continue
        if choice == "Q":
            break
        if choice in ("1", "2", "3"):
            sequence_mode(choice)
        else:
            dispatch(choice)

        print()
        show_menu()


if __name__ == "__main__":
    main()
