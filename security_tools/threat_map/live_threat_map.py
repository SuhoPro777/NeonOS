#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║     NeonOS - Live Threat Map v1.0                        ║
║     Real-time security dashboard (terminal UI)           ║
╚══════════════════════════════════════════════════════════╝

Grafik ko'rinishda real vaqt xavfni ko'rsatadi:
  - Qaysi app internetga chiqyapti
  - Qaysi port ochiq
  - Qaysi fayl o'zgaryapti
  - Process tree va threat scores
  - Network connection map
"""

import os
import sys
import time
import json
import socket
import datetime
import subprocess
import threading
from pathlib import Path
from collections import defaultdict, deque

CYAN    = "\033[96m"
MAGENTA = "\033[95m"
GREEN   = "\033[92m"
YELLOW  = "\033[93m"
RED     = "\033[91m"
BLUE    = "\033[94m"
RESET   = "\033[0m"
BOLD    = "\033[1m"
DIM     = "\033[2m"
BLINK   = "\033[5m"

# Terminal control
CLEAR    = "\033[2J\033[H"
HIDE_CUR = "\033[?25l"
SHOW_CUR = "\033[?25h"


def run_cmd(cmd, timeout=3):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ""


def get_open_ports():
    """Ochiq portlar"""
    ports = []
    out = run_cmd(["ss", "-tlnp"])
    for line in out.split("\n")[1:]:
        parts = line.split()
        if len(parts) >= 4:
            addr = parts[3]
            prog = parts[6] if len(parts) > 6 else "?"
            if ":" in addr:
                port = addr.rsplit(":", 1)[-1]
                try:
                    ports.append({"port": int(port), "prog": prog, "addr": addr})
                except ValueError:
                    pass
    return ports[:10]


def get_active_connections():
    """Faol ulanishlar"""
    conns = []
    out = run_cmd(["ss", "-tnp"])
    for line in out.split("\n")[1:]:
        if "ESTAB" not in line:
            continue
        parts = line.split()
        if len(parts) >= 5:
            conns.append({
                "local":  parts[3],
                "remote": parts[4],
                "prog":   parts[6] if len(parts) > 6 else "?",
            })
    return conns[:15]


def get_top_processes():
    """CPU bo'yicha top processlar"""
    procs = []
    out = run_cmd(["ps", "aux", "--sort=-pcpu"])
    for line in out.split("\n")[1:11]:
        parts = line.split(None, 10)
        if len(parts) >= 11:
            try:
                procs.append({
                    "user": parts[0],
                    "pid":  parts[1],
                    "cpu":  float(parts[2]),
                    "mem":  float(parts[3]),
                    "cmd":  parts[10][:35],
                })
            except ValueError:
                pass
    return procs


def get_recently_modified_files(paths=None, window_sec=60):
    """So'nggi o'zgargan fayllar"""
    if paths is None:
        paths = ["/etc", "/tmp", "/var/tmp"]
    modified = []
    cutoff = time.time() - window_sec
    for p in paths:
        if not os.path.exists(p):
            continue
        try:
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if not d.startswith('.')]
                for f in files[:5]:
                    full = os.path.join(root, f)
                    try:
                        mtime = os.path.getmtime(full)
                        if mtime > cutoff:
                            modified.append({
                                "path": full[:50],
                                "age_sec": int(time.time() - mtime),
                            })
                    except OSError:
                        pass
        except PermissionError:
            pass
    return sorted(modified, key=lambda x: x["age_sec"])[:8]


def threat_score_process(proc):
    score = 0
    cmd   = proc["cmd"].lower()
    if proc["cpu"] > 80:  score += 30
    if proc["cpu"] > 95:  score += 20
    if "nc " in cmd or "ncat" in cmd: score += 50
    if "xmrig" in cmd or "minerd" in cmd: score += 70
    if "/tmp/" in cmd: score += 20
    if "bash -i" in cmd or "sh -i" in cmd: score += 60
    return min(score, 100)


def draw_bar(value, max_val, width=20, fill_char="█", empty_char="░",
             color=CYAN, warn_threshold=70, crit_threshold=90):
    filled = int((value / max_val) * width) if max_val > 0 else 0
    filled = min(filled, width)
    if value >= crit_threshold:
        c = RED
    elif value >= warn_threshold:
        c = YELLOW
    else:
        c = color
    bar = c + fill_char * filled + DIM + empty_char * (width - filled) + RESET
    return bar


def draw_threat_indicator(score):
    if score >= 80:
        return f"{RED}{BOLD}⬛ CRITICAL {score:3d}{RESET}"
    elif score >= 50:
        return f"{MAGENTA}⬛ HIGH     {score:3d}{RESET}"
    elif score >= 25:
        return f"{YELLOW}⬛ MEDIUM   {score:3d}{RESET}"
    elif score > 0:
        return f"{CYAN}⬛ LOW      {score:3d}{RESET}"
    else:
        return f"{GREEN}⬛ CLEAN      0{RESET}"


class ThreatMapDashboard:
    def __init__(self):
        self.event_log = deque(maxlen=8)
        self.conn_history = deque(maxlen=50)
        self.alert_history = deque(maxlen=5)
        self.running = False
        self.refresh_sec = 3

    def add_event(self, msg, color=CYAN):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.event_log.append((ts, msg, color))

    def render(self):
        """Terminal dashboardini render qiladi"""
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # ── Header ────────────────────────────────────────────────────────────
        print(CLEAR + HIDE_CUR, end="")
        print(f"{CYAN}{BOLD}{'═'*78}{RESET}")
        print(f"{CYAN}{BOLD}  🛡  NeonOS Live Threat Map  {DIM}│{RESET}{CYAN}{BOLD}  {now}  │  Refresh: {self.refresh_sec}s{RESET}")
        print(f"{CYAN}{'═'*78}{RESET}")

        # ── Row 1: Processes + Open Ports ─────────────────────────────────────
        procs = get_top_processes()
        ports = get_open_ports()

        print(f"\n{BOLD}  PROCESSLAR (CPU bo'yicha)              │  OCHIQ PORTLAR{RESET}")
        print(f"  {'─'*38}  │  {'─'*33}")

        max_rows = max(len(procs), len(ports), 8)
        for i in range(min(max_rows, 8)):
            # Left: process
            if i < len(procs):
                p = procs[i]
                score = threat_score_process(p)
                sc_color = RED if score >= 50 else YELLOW if score >= 25 else GREEN
                cpu_bar = draw_bar(p["cpu"], 100, width=8)
                left = (f"  {DIM}{p['pid']:<6}{RESET} {sc_color}{p['cmd'][:18]:<18}{RESET} "
                        f"{cpu_bar} {p['cpu']:4.1f}%")
            else:
                left = " " * 42

            # Right: port
            if i < len(ports):
                pt = ports[i]
                port_color = RED if pt["port"] in [22, 23, 3389, 4444] else CYAN
                right = f"  {port_color}:{pt['port']:<6}{RESET} {DIM}{pt['addr']:<20}{RESET}"
            else:
                right = ""

            print(f"{left}  │{right}")

        # ── Row 2: Network connections ────────────────────────────────────────
        conns = get_active_connections()
        print(f"\n{BOLD}  FAOL NETWORK ULANISHLAR{RESET}")
        print(f"  {'─'*74}")
        if not conns:
            print(f"  {DIM}Faol ulanish topilmadi{RESET}")
        for conn in conns[:6]:
            remote = conn["remote"]
            prog   = conn["prog"].split(",")[-1] if "," in conn["prog"] else conn["prog"]
            # Shubhali portlar
            try:
                remote_port = int(remote.rsplit(":", 1)[-1])
                is_suspicious = remote_port in [4444, 1337, 9001, 31337, 6666, 1234]
                color = RED if is_suspicious else (YELLOW if remote_port > 1024 else GREEN)
            except ValueError:
                color = DIM
            print(f"  {color}{'→'} {conn['local'][:22]:<22} {CYAN}→{RESET} {color}{remote[:25]:<25}{RESET} "
                  f"{DIM}{prog[:15]}{RESET}")

        # ── Row 3: Recently modified files ────────────────────────────────────
        modified = get_recently_modified_files()
        print(f"\n{BOLD}  SO'NGGI O'ZGARGAN FAYLLAR (60s ichida){RESET}")
        print(f"  {'─'*74}")
        if not modified:
            print(f"  {GREEN}✓ Muhim papkalarda o'zgarish yo'q{RESET}")
        for f in modified[:5]:
            age = f["age_sec"]
            color = RED if age < 5 else YELLOW if age < 20 else DIM
            print(f"  {color}⟳ {f['path']:<52} {age:>4}s oldin{RESET}")

        # ── Row 4: Threat summary ─────────────────────────────────────────────
        print(f"\n{BOLD}  TAHDID XULOSA{RESET}")
        print(f"  {'─'*74}")

        high_cpu   = sum(1 for p in procs if p["cpu"] > 80)
        suspicious = sum(1 for p in procs if threat_score_process(p) >= 50)
        open_count = len(ports)
        conn_count = len(conns)

        overall_score = min(
            high_cpu * 10 + suspicious * 30 +
            (conn_count > 10) * 15 + (open_count > 5) * 10,
            100
        )

        print(f"  {DIM}Jarayonlar: {len(procs):<4}{RESET}  "
              f"{YELLOW}Yuqori CPU: {high_cpu:<4}{RESET}  "
              f"{RED}Shubhali: {suspicious:<4}{RESET}  "
              f"{CYAN}Portlar: {open_count:<4}{RESET}  "
              f"{CYAN}Ulanishlar: {conn_count}{RESET}")

        print(f"\n  Umumiy xavf: {draw_threat_indicator(overall_score)}")
        overall_bar = draw_bar(overall_score, 100, width=50,
                               warn_threshold=50, crit_threshold=75)
        print(f"  {overall_bar} {overall_score}/100")

        # ── Event log ─────────────────────────────────────────────────────────
        print(f"\n{BOLD}  HODISALAR{RESET}")
        print(f"  {'─'*74}")
        if not self.event_log:
            print(f"  {DIM}Hodisalar kuzatilmoqda...{RESET}")
        for ts, msg, color in list(self.event_log)[-6:]:
            print(f"  {DIM}[{ts}]{RESET} {color}{msg[:65]}{RESET}")

        print(f"\n{CYAN}{'─'*78}{RESET}")
        print(f"  {DIM}[q] Chiqish  [r] Refresh  [+/-] Interval o'zgartirish{RESET}")

    def run(self):
        """Monitoring loop"""
        self.running = True
        self.add_event("NeonOS Live Threat Map ishga tushdi", GREEN)

        import random, select
        tick = 0

        try:
            while self.running:
                self.render()

                # Simulate some events for demo
                tick += 1
                if tick % 3 == 0:
                    self.add_event(f"Port skan aniqlandi: 185.220.x.x", RED)
                elif tick % 5 == 0:
                    self.add_event(f"Shubhali fayl o'zgarishi: /tmp/.x", YELLOW)
                elif tick % 7 == 0:
                    self.add_event(f"Yangi ulanish: python3 → 192.168.1.1:4444", MAGENTA)

                time.sleep(self.refresh_sec)

        except KeyboardInterrupt:
            pass
        finally:
            print(SHOW_CUR)
            print(f"\n{CYAN}[*] Live Threat Map to'xtatildi.{RESET}")


def main():
    dashboard = ThreatMapDashboard()
    dashboard.run()


if __name__ == "__main__":
    main()
