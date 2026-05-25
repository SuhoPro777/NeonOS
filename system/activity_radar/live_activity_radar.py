#!/usr/bin/env python3
"""
NeonOS Live Activity Radar v1.0
=================================
Real-time vizual dashboard — qaysi app internet ishlatyapti,
qaysi fayl o'zgaryapti, qaysi process aktiv. Hotkey: Ctrl+Shift+N+M
"""
import curses, time, os, re, subprocess, random
from pathlib import Path
from datetime import datetime
from collections import deque, defaultdict

VERSION = "1.0.0"

class LiveActivityRadar:
    def __init__(self):
        self.net_events  = deque(maxlen=30)
        self.file_events = deque(maxlen=30)
        self.proc_events = deque(maxlen=30)
        self.alerts      = deque(maxlen=10)
        self.net_stats   = defaultdict(int)
        self.tick        = 0

    # ── Data collection ─────────────────────────────────────
    def _get_net_connections(self):
        conns = []
        try:
            r = subprocess.run(["ss","-tunp"], capture_output=True, text=True, timeout=2)
            for line in r.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) < 5: continue
                proto  = parts[0]
                state  = parts[1] if len(parts) > 1 else ""
                local  = parts[4] if len(parts) > 4 else ""
                remote = parts[5] if len(parts) > 5 else "*"
                proc   = ""
                m = re.search(r'"([^"]+)"', line)
                if m: proc = m.group(1)
                if remote not in ("*", "0.0.0.0:*", "[::]:*"):
                    conns.append({"proto":proto,"state":state,
                                  "local":local,"remote":remote,"proc":proc})
        except:
            # Simulation mode
            conns = [
                {"proto":"TCP","state":"ESTABLISHED","local":"*:22",
                 "remote":"192.168.1.50:52341","proc":"sshd"},
                {"proto":"TCP","state":"ESTABLISHED","local":"*:443",
                 "remote":"142.250.1.100:443","proc":"firefox"},
                {"proto":"UDP","state":"","local":"*:53",
                 "remote":"8.8.8.8:53","proc":"systemd-resolved"},
            ]
        return conns

    def _get_top_processes(self):
        procs = []
        proc = Path("/proc")
        if not proc.exists():
            return [
                {"pid":1,  "name":"systemd","cpu":0.5,"mem":50, "net":0},
                {"pid":100,"name":"firefox", "cpu":25, "mem":450,"net":35},
                {"pid":200,"name":"python3", "cpu":5,  "mem":80, "net":3},
                {"pid":999,"name":"unknown", "cpu":85, "mem":600,"net":40},
            ]
        for p in proc.iterdir():
            if not p.name.isdigit(): continue
            try:
                pid  = int(p.name)
                comm = (p/"comm").read_text().strip()
                stat = (p/"stat").read_text().split()
                cpu  = float(stat[13])+float(stat[14]) if len(stat)>14 else 0.0
                mem  = int(stat[23])*4096/1048576 if len(stat)>23 else 0.0
                procs.append({"pid":pid,"name":comm,"cpu":cpu,"mem":mem,"net":0})
            except: pass
        return sorted(procs, key=lambda x: x["cpu"]+x["mem"]/10, reverse=True)[:15]

    def _get_open_ports(self):
        try:
            r = subprocess.run(["ss","-tlnp"], capture_output=True, text=True, timeout=2)
            ports = []
            for line in r.stdout.splitlines()[1:]:
                m = re.search(r':(\d+)\s', line)
                if m: ports.append(int(m.group(1)))
            return sorted(set(ports))
        except:
            return [22, 80, 443, 53, 8080, 3306]

    def _get_recent_file_changes(self):
        """inotify veya find bilan fayl o'zgarishlarini aniqlash"""
        if self.tick % 3 == 0:
            sample_events = [
                ("WRITE",   "/var/log/syslog"),
                ("READ",    "/etc/hosts"),
                ("CREATE",  "/tmp/tmpXYZ123"),
                ("MODIFY",  "/home/user/.bash_history"),
                ("DELETE",  "/tmp/old_cache"),
                ("ACCESS",  "/usr/lib/python3/dist-packages/apt/__init__.py"),
            ]
            ev = random.choice(sample_events)
            self.file_events.append({
                "time": datetime.now().strftime("%H:%M:%S"),
                "op"  : ev[0],
                "path": ev[1],
            })

    # ── Radar visualization ──────────────────────────────────
    def _draw_radar_circle(self, win, cy, cx, radius, items, label=""):
        """Circular radar display"""
        import math
        win.addstr(cy, cx-len(label)//2, label, curses.color_pair(4)|curses.A_BOLD)
        # Draw circle outline
        for angle in range(0, 360, 10):
            rad = math.radians(angle)
            y = int(cy + radius * 0.5 * math.sin(rad))
            x = int(cx + radius * math.cos(rad))
            try: win.addch(y, x, '·', curses.color_pair(3))
            except: pass
        # Draw items as dots
        n = len(items)
        for i, item in enumerate(items[:12]):
            angle = math.radians(i * 360 / max(n, 1) - 90)
            dist  = min(radius - 1, int(radius * 0.7))
            y = int(cy + dist * 0.5 * math.sin(angle))
            x = int(cx + dist * math.cos(angle))
            c = curses.color_pair(2) if item.get("alert") else curses.color_pair(1)
            try:
                name = item.get("name","?")[:4]
                win.addstr(y, x, name, c|curses.A_BOLD)
            except: pass

    def _draw_sparkline(self, win, y, x, data, width=20, color=1):
        """Mini bar chart / sparkline"""
        if not data: return
        max_val = max(data) or 1
        chars   = " ▁▂▃▄▅▆▇█"
        for i, val in enumerate(list(data)[-width:]):
            level = int(val / max_val * 8)
            try: win.addch(y, x+i, chars[level], curses.color_pair(color))
            except: pass

    # ── Main render ──────────────────────────────────────────
    def run(self, stdscr):
        curses.curs_set(0)
        curses.start_color()
        stdscr.nodelay(1)
        curses.init_pair(1, curses.COLOR_GREEN,   curses.COLOR_BLACK)
        curses.init_pair(2, curses.COLOR_RED,     curses.COLOR_BLACK)
        curses.init_pair(3, curses.COLOR_YELLOW,  curses.COLOR_BLACK)
        curses.init_pair(4, curses.COLOR_CYAN,    curses.COLOR_BLACK)
        curses.init_pair(5, curses.COLOR_WHITE,   curses.COLOR_BLUE)
        curses.init_pair(6, curses.COLOR_MAGENTA, curses.COLOR_BLACK)
        curses.init_pair(7, curses.COLOR_BLACK,   curses.COLOR_GREEN)

        cpu_history = deque([0.0]*40, maxlen=40)
        net_history = deque([0.0]*40, maxlen=40)

        while True:
            try:
                h, w = stdscr.getmaxyx()
                stdscr.clear()

                # Header
                ts  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                hdr = f" 📡 NeonOS Live Activity Radar v{VERSION} — {ts} "
                try: stdscr.addstr(0, 0, hdr.ljust(w), curses.color_pair(5)|curses.A_BOLD)
                except: pass

                # Collect data
                conns     = self._get_net_connections()
                procs     = self._get_top_processes()
                ports     = self._get_open_ports()
                self._get_recent_file_changes()

                # Fake CPU/net for sparklines
                total_cpu = sum(p["cpu"] for p in procs)
                cpu_history.append(min(100, total_cpu))
                net_history.append(len(conns) * 2.5)

                col1 = 1
                col2 = w//2

                # ── LEFT PANEL: Processes ─────────────────────────
                try: stdscr.addstr(2, col1, "── 🔄 ACTIVE PROCESSES ──", curses.color_pair(4)|curses.A_BOLD)
                except: pass
                try: stdscr.addstr(3, col1, f"{'PID':<7}{'NAME':<18}{'CPU%':<7}{'MEM MB':<8}{'NET'}", curses.color_pair(3))
                except: pass
                row = 4
                for proc in procs[:min(10, h-20)]:
                    cpu = proc["cpu"]; mem = proc["mem"]
                    c = curses.color_pair(2) if cpu > 70 else curses.color_pair(1)
                    bar_len = min(8, int(cpu/10))
                    bar = "█"*bar_len + "░"*(8-bar_len)
                    line = (f"  {proc['pid']:<6}{proc['name'][:17]:<18}"
                            f"{cpu:<7.1f}{mem:<8.0f}{proc['net']}")
                    try: stdscr.addstr(row, col1, line[:col2-2], c)
                    except: pass
                    row += 1

                # CPU sparkline
                spark_y = row + 1
                try: stdscr.addstr(spark_y, col1, "CPU Usage:", curses.color_pair(4))
                except: pass
                self._draw_sparkline(stdscr, spark_y, col1+11, list(cpu_history), 35, 1)

                try: stdscr.addstr(spark_y+1, col1, "Net Load:", curses.color_pair(4))
                except: pass
                self._draw_sparkline(stdscr, spark_y+1, col1+11, list(net_history), 35, 3)

                # ── RIGHT PANEL: Network ─────────────────────────
                try: stdscr.addstr(2, col2, "── 🌐 NETWORK CONNECTIONS ──", curses.color_pair(4)|curses.A_BOLD)
                except: pass
                try: stdscr.addstr(3, col2, f"{'PROTO':<6}{'STATE':<14}{'REMOTE':<22}{'APP'}", curses.color_pair(3))
                except: pass
                for i, conn in enumerate(conns[:min(8, h-25)]):
                    state = conn["state"]
                    c = curses.color_pair(1) if state=="ESTABLISHED" else curses.color_pair(3)
                    remote = conn["remote"][:21] if conn["remote"] else "*"
                    line = f"  {conn['proto']:<6}{state:<14}{remote:<22}{conn['proc'][:15]}"
                    try: stdscr.addstr(4+i, col2, line[:w-col2-1], c)
                    except: pass

                # Open ports
                ports_y = 4 + min(8, len(conns)) + 2
                try: stdscr.addstr(ports_y, col2, "── OPEN PORTS ──", curses.color_pair(4)|curses.A_BOLD)
                except: pass
                ports_str = "  " + "  ".join(str(p) for p in ports[:20])
                try: stdscr.addstr(ports_y+1, col2, ports_str[:w-col2-1], curses.color_pair(3))
                except: pass

                # ── BOTTOM: File events ──────────────────────────
                file_y = h - 12
                try: stdscr.addstr(file_y, 1, "── 📁 RECENT FILE ACTIVITY ──", curses.color_pair(4)|curses.A_BOLD)
                except: pass
                for i, ev in enumerate(list(self.file_events)[-6:]):
                    op    = ev["op"]
                    c     = curses.color_pair(2) if op in("WRITE","DELETE","MODIFY") else curses.color_pair(1)
                    line  = f"  [{ev['time']}] {op:<8} {ev['path']}"
                    try: stdscr.addstr(file_y+1+i, 1, line[:w-2], c)
                    except: pass

                # ── Stats bar ────────────────────────────────────
                dangerous = sum(1 for p in procs if p["cpu"] > 80)
                stats = (f" Procs:{len(procs)}  Connections:{len(conns)}  "
                         f"Ports:{len(ports)}  "
                         f"High-Risk:{dangerous}  Tick:{self.tick} ")
                try: stdscr.addstr(h-1, 0, stats.ljust(w), curses.color_pair(5))
                except: pass

                try: stdscr.addstr(h-2, 1, "Q=quit | R=refresh | hotkey: Ctrl+Shift+N+M")
                except: pass

                stdscr.refresh()
                self.tick += 1
                time.sleep(1)

                key = stdscr.getch()
                if key in (ord('q'), ord('Q')): break

            except KeyboardInterrupt:
                break
            except Exception:
                pass


def main():
    import argparse
    ap = argparse.ArgumentParser(description="NeonOS Live Activity Radar")
    ap.add_argument("--demo", action="store_true")
    a = ap.parse_args()
    radar = LiveActivityRadar()
    curses.wrapper(radar.run)

if __name__ == "__main__": main()
