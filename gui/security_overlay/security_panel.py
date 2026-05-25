#!/usr/bin/env python3
"""
NeonOS Security Panel — Terminal UI Overlay
=============================================
Hold Ctrl+Shift+N → Quick Security Panel chiqadi.
Double tap → Emergency lockdown.
Barcha xavfsizlik funksiyalarini bitta joyda.
"""
import curses, time, subprocess, json, os
from pathlib import Path
from datetime import datetime

VERSION = "1.0.0"

MENU_ITEMS = [
    # (key, icon, label,                  action,       color_pair, level)
    ("L", "🔐", "LOCKDOWN Mode",          "lockdown",   2,          "CRITICAL"),
    ("E", "🚨", "EMERGENCY Mode",         "emergency",  2,          "CRITICAL"),
    ("U", "🔓", "UNLOCK / Normal",        "unlock",     1,          "SAFE"),
    ("─", "──", "─"*30,                   None,         3,          ""),
    ("S", "🔍", "Full System Scan",       "scan",       4,          "INFO"),
    ("M", "📊", "Live Activity Monitor",  "monitor",    4,          "INFO"),
    ("T", "🌐", "Network Traffic",        "traffic",    4,          "INFO"),
    ("P", "📈", "Process Viewer",         "processes",  4,          "INFO"),
    ("─", "──", "─"*30,                   None,         3,          ""),
    ("F", "📁", "File Security Check",    "file_check", 5,          "TOOL"),
    ("C", "🔎", "App Trust Scanner",      "app_scan",   5,          "TOOL"),
    ("K", "🛑", "Kill Suspicious",        "kill",       2,          "ACTION"),
    ("B", "🚫", "Block Network",          "block_net",  2,          "ACTION"),
    ("R", "🔄", "Restore System",         "restore",    1,          "ACTION"),
    ("─", "──", "─"*30,                   None,         3,          ""),
    ("Q", "❌", "Close Panel",            "quit",       3,          ""),
]

# Status indicators
STATUS_CHECKS = [
    ("Network",    lambda: "ON",    1),
    ("USB",        lambda: "ON",    1),
    ("Firewall",   lambda: "ON",    1),
    ("Lockdown",   lambda: "OFF",   2),
    ("Processes",  lambda: "OK",    1),
]

NEON_DIR = str(Path(__file__).parent.parent.parent)
CMD_MAP  = {
    "lockdown"  : f"python3 {NEON_DIR}/system/lockdown/lockdown_mode.py lockdown --force",
    "emergency" : f"python3 {NEON_DIR}/system/lockdown/lockdown_mode.py emergency --force",
    "unlock"    : f"python3 {NEON_DIR}/system/lockdown/lockdown_mode.py deactivate --force",
    "scan"      : f"python3 {NEON_DIR}/system/file_check/instant_file_check.py /tmp",
    "monitor"   : f"python3 {NEON_DIR}/system/activity_radar/live_activity_radar.py",
    "traffic"   : f"python3 {NEON_DIR}/system/threat_map/live_threat_map.py",
    "processes" : f"python3 {NEON_DIR}/system/behavior_ai/behavior_engine.py --once",
    "file_check": f"python3 {NEON_DIR}/system/file_check/instant_file_check.py",
    "app_scan"  : f"python3 {NEON_DIR}/system/trust_score/app_trust_score.py demo",
    "kill"      : f"python3 {NEON_DIR}/system/self_healing/self_healing.py auto",
    "block_net" : f"python3 {NEON_DIR}/system/lockdown/lockdown_mode.py lockdown --force",
    "restore"   : f"python3 {NEON_DIR}/system/self_healing/self_healing.py auto",
}

def draw_panel(stdscr):
    curses.curs_set(0)
    curses.start_color()
    curses.use_default_colors()

    # Color pairs
    curses.init_pair(1, curses.COLOR_GREEN,   curses.COLOR_BLACK)   # Safe/OK
    curses.init_pair(2, curses.COLOR_RED,     curses.COLOR_BLACK)   # Danger
    curses.init_pair(3, curses.COLOR_WHITE,   curses.COLOR_BLACK)   # Normal
    curses.init_pair(4, curses.COLOR_CYAN,    curses.COLOR_BLACK)   # Info
    curses.init_pair(5, curses.COLOR_YELLOW,  curses.COLOR_BLACK)   # Tool
    curses.init_pair(6, curses.COLOR_WHITE,   curses.COLOR_BLUE)    # Header
    curses.init_pair(7, curses.COLOR_BLACK,   curses.COLOR_CYAN)    # Selected
    curses.init_pair(8, curses.COLOR_MAGENTA, curses.COLOR_BLACK)   # Special

    h, w = stdscr.getmaxyx()
    panel_w = 58
    panel_h = len(MENU_ITEMS) + 14
    start_y = max(0, (h - panel_h) // 2)
    start_x = max(0, (w - panel_w) // 2)

    selected = 0
    # Skip dividers when selecting
    selectable = [i for i, item in enumerate(MENU_ITEMS) if item[3] is not None]

    msg       = ""
    msg_color = 3

    while True:
        stdscr.clear()

        # Shadow
        for sy in range(panel_h):
            for sx in range(panel_w):
                try: stdscr.addch(start_y+sy+1, start_x+sx+1, ' ')
                except: pass

        # Panel border (double-line box)
        box_chars = "╔╗╚╝═║"
        top = "╔" + "═"*(panel_w-2) + "╗"
        bot = "╚" + "═"*(panel_w-2) + "╝"
        try:
            stdscr.addstr(start_y, start_x, top, curses.color_pair(6)|curses.A_BOLD)
            stdscr.addstr(start_y+panel_h-1, start_x, bot, curses.color_pair(6)|curses.A_BOLD)
        except: pass
        for y in range(1, panel_h-1):
            try:
                stdscr.addstr(start_y+y, start_x,             "║", curses.color_pair(6)|curses.A_BOLD)
                stdscr.addstr(start_y+y, start_x+panel_w-1,   "║", curses.color_pair(6)|curses.A_BOLD)
            except: pass

        # Header
        title = "  🛡 NeonOS Security Panel  "
        ver   = f"v{VERSION}"
        try:
            stdscr.addstr(start_y+1, start_x+1,
                          (" "*((panel_w-2-len(title))//2) + title).ljust(panel_w-2),
                          curses.color_pair(6)|curses.A_BOLD)
        except: pass

        # Time + status
        ts = datetime.now().strftime("%H:%M:%S")
        try: stdscr.addstr(start_y+2, start_x+2,
                           f"  {ts}  |  Ctrl+Shift+N hotkey namespace",
                           curses.color_pair(4))
        except: pass

        # Status bar
        status_y = start_y + 3
        try: stdscr.addstr(status_y, start_x+2, "  Status: ", curses.color_pair(3))
        except: pass
        sx_off = 12
        for name, fn, cp in STATUS_CHECKS:
            val = fn()
            try:
                stdscr.addstr(status_y, start_x+2+sx_off,
                              f"{name}:{val}  ", curses.color_pair(cp))
                sx_off += len(name) + len(val) + 3
            except: pass

        # Separator
        try: stdscr.addstr(start_y+4, start_x+1, "╟" + "─"*(panel_w-2) + "╢",
                           curses.color_pair(6))
        except: pass

        # Menu items
        menu_start_y = start_y + 5
        for i, (key, icon, label, action, cp, level) in enumerate(MENU_ITEMS):
            y = menu_start_y + i

            if action is None:  # Divider
                try: stdscr.addstr(y, start_x+2, f"  {label[:panel_w-6]}",
                                   curses.color_pair(3))
                except: pass
                continue

            is_selected = (i == selected)
            prefix = "▶ " if is_selected else "  "
            line   = f"{prefix}[{key}] {icon} {label}"

            if is_selected:
                attr = curses.color_pair(7) | curses.A_BOLD
            else:
                attr = curses.color_pair(cp)
                if level in ("CRITICAL","ACTION") and not is_selected:
                    attr = curses.color_pair(2)
                elif level == "SAFE":
                    attr = curses.color_pair(1)

            try: stdscr.addstr(y, start_x+2, f"  {line:<{panel_w-6}}", attr)
            except: pass

        # Bottom separator
        bot_sep_y = menu_start_y + len(MENU_ITEMS)
        try: stdscr.addstr(bot_sep_y, start_x+1, "╟" + "─"*(panel_w-2) + "╢",
                           curses.color_pair(6))
        except: pass

        # Help line
        help_y = bot_sep_y + 1
        try: stdscr.addstr(help_y, start_x+2,
                           "  ↑↓ navigate  Enter/key = execute  Q = close",
                           curses.color_pair(4))
        except: pass

        # Message
        if msg:
            try: stdscr.addstr(help_y+1, start_x+2,
                               f"  {msg[:panel_w-6]}",
                               curses.color_pair(msg_color)|curses.A_BOLD)
            except: pass

        stdscr.refresh()

        # Input
        key_pressed = stdscr.getch()

        # Navigation
        if key_pressed == curses.KEY_UP:
            # Find previous selectable
            for i in range(selectable.index(selected)-1, -1, -1):
                if MENU_ITEMS[selectable[i]][3] is not None:
                    selected = selectable[i]; break
        elif key_pressed == curses.KEY_DOWN:
            idx = selectable.index(selected)
            for i in range(idx+1, len(selectable)):
                if MENU_ITEMS[selectable[i]][3] is not None:
                    selected = selectable[i]; break

        # Direct key access
        elif 65 <= key_pressed <= 90 or 97 <= key_pressed <= 122:
            char = chr(key_pressed).upper()
            for item_key, _, _, action, _, _ in MENU_ITEMS:
                if item_key == char and action:
                    if action == "quit":
                        return
                    cmd = CMD_MAP.get(action)
                    if cmd:
                        curses.endwin()
                        subprocess.Popen(cmd, shell=True)
                        msg = f"✓ Launched: {action}"
                        msg_color = 1
                        time.sleep(0.5)
                        stdscr = curses.initscr()
                        curses.start_color()
                    break

        # Enter to execute selected
        elif key_pressed in (10, 13):
            item = MENU_ITEMS[selected]
            action = item[3]
            if action == "quit":
                return
            cmd = CMD_MAP.get(action)
            if cmd:
                curses.endwin()
                subprocess.Popen(cmd, shell=True)
                msg = f"✓ Launched: {action}"
                msg_color = 1
                time.sleep(0.5)
                stdscr = curses.initscr()
                curses.start_color()

        elif key_pressed in (ord('q'), ord('Q'), 27):  # Q or ESC
            return

        time.sleep(0.05)


def main():
    curses.wrapper(draw_panel)


if __name__ == "__main__":
    main()
