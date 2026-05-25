#!/usr/bin/env python3
"""
NeonOS NeonWPS - All-in-One Office Suite (like WPS Office)
Unified launcher for Writer, Calc, Impress + document conversion
"""

import curses
import os
import sys
import subprocess
import json
import argparse
import glob
from typing import List, Dict, Optional, Tuple
from datetime import datetime

VERSION = "1.0.0"

BANNER = r"""
 _  _              __      ______  ___
| \| |___ ___ _ _ \ \    / /  _ \/ __|
| .` / -_) _ \ ' \ \ \/\/ /| |_) \__ \
|_|\_\___\___/_||_| \_/\_/ |  __/|___/
                             |_|
  NeonOS NeonWPS v{} — All-in-One Office Suite
""".format(VERSION)

SUITE_APPS = [
    {"name": "NeonWriter",   "icon": "📝", "desc": "Word processor — .txt, .md, .nw",
     "cmd": "neonwriter.py",  "dir": "writer",  "exts": [".txt", ".md", ".nw", ".html"]},
    {"name": "NeonCalc",     "icon": "📊", "desc": "Spreadsheet — .csv, .nc",
     "cmd": "neoncalc.py",    "dir": "calc",    "exts": [".csv", ".nc"]},
    {"name": "NeonImpress",  "icon": "📽", "desc": "Presentations — .json",
     "cmd": "neonimpress.py", "dir": "impress", "exts": [".json"]},
    {"name": "NeonEdit",     "icon": "✏️", "desc": "Code/text editor — any file",
     "cmd": "neonedit.py",    "dir": "text_editor", "exts": ["*"]},
    {"name": "NeonPDF",      "icon": "📄", "desc": "PDF viewer — .pdf",
     "cmd": "neonpdf.py",     "dir": "pdf_viewer",  "exts": [".pdf"]},
    {"name": "NeonSheet",    "icon": "📋", "desc": "Spreadsheet (original) — .csv",
     "cmd": "neonsheet.py",   "dir": "spreadsheet", "exts": [".csv"]},
    {"name": "NeonNotes",    "icon": "📓", "desc": "Notes & notebooks",
     "cmd": "neonnotes.py",   "dir": "notes",       "exts": [".note", ".txt"]},
    {"name": "NeonCalendar", "icon": "📅", "desc": "Calendar & scheduler",
     "cmd": "neoncal.py",     "dir": "calendar",    "exts": []},
]

RECENT_FILE = os.path.expanduser("~/.neonwps_recent.json")
TEMPLATE_DIR = os.path.expanduser("~/.neonwps_templates")

def load_recent() -> List[Dict]:
    try:
        with open(RECENT_FILE) as f:
            return json.load(f)[:10]
    except:
        return []

def save_recent(files: List[Dict]):
    try:
        with open(RECENT_FILE, "w") as f:
            json.dump(files[:10], f, indent=2)
    except:
        pass

def add_recent(path: str, app: str):
    files = load_recent()
    # Remove existing entry for same path
    files = [f for f in files if f.get("path") != path]
    files.insert(0, {"path": path, "app": app,
                     "time": datetime.now().isoformat()})
    save_recent(files)

def detect_app(filename: str) -> Optional[Dict]:
    _, ext = os.path.splitext(filename.lower())
    for app in SUITE_APPS:
        if ext in app["exts"] or "*" in app["exts"]:
            return app
    return SUITE_APPS[0]  # default to writer

def launch_app(app: Dict, filepath: Optional[str] = None):
    """Launch a NeonWPS application"""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    app_dir    = os.path.join(os.path.dirname(script_dir), "office_tools", app["dir"])
    script     = os.path.join(app_dir, app["cmd"])

    if not os.path.exists(script):
        # Try relative
        script = os.path.join(script_dir, "..", app["dir"], app["cmd"])

    cmd = [sys.executable, script]
    if filepath:
        cmd.append(filepath)
        add_recent(filepath, app["name"])

    try:
        subprocess.run(cmd)
    except FileNotFoundError:
        print(f"\n  [!] App not found: {script}")
        print(f"  Try: python3 {script}")
        input("  Press Enter to continue...")

def convert_document(src: str, dst_ext: str) -> bool:
    """Simple document conversion (TXT → HTML → MD)"""
    src_ext = os.path.splitext(src)[1].lower()
    dst     = os.path.splitext(src)[0] + dst_ext

    try:
        with open(src, errors="replace") as f:
            content = f.read()
    except:
        return False

    if src_ext in (".txt", ".md") and dst_ext == ".html":
        import re
        lines = content.split("\n")
        body = ""
        for line in lines:
            if line.startswith("# "):   body += f"<h1>{line[2:]}</h1>\n"
            elif line.startswith("## "): body += f"<h2>{line[3:]}</h2>\n"
            elif not line.strip():       body += "<br>\n"
            else:
                line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
                line = re.sub(r"\*(.+?)\*",     r"<i>\1</i>", line)
                body += f"<p>{line}</p>\n"
        html = f"<!DOCTYPE html><html><head><meta charset='UTF-8'></head><body>{body}</body></html>"
        with open(dst, "w") as f:
            f.write(html)
        return True

    elif src_ext == ".csv" and dst_ext == ".html":
        import csv
        with open(src, newline="", errors="replace") as f:
            rows = list(csv.reader(f))
        table = "<table border='1'>"
        for i, row in enumerate(rows):
            tag = "th" if i == 0 else "td"
            table += "<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in row) + "</tr>"
        table += "</table>"
        html = f"<!DOCTYPE html><html><body>{table}</body></html>"
        with open(dst, "w") as f:
            f.write(html)
        return True

    return False


# ── TUI Launcher ──────────────────────────────────────────────────
class WPSLauncher:
    def __init__(self):
        self.selected  = 0
        self.tab       = 0   # 0=Apps, 1=Recent, 2=New
        self.status    = ""
        self.recent    = load_recent()

    def draw(self, stdscr):
        h, w = stdscr.getmaxyx()
        stdscr.clear()

        # Header
        for i, line in enumerate(BANNER.strip().split("\n")):
            try: stdscr.addstr(i, max(0, (w-len(line))//2), line[:w], curses.color_pair(3))
            except: pass

        header_h = len(BANNER.strip().split("\n")) + 1

        # Tabs
        tabs = ["  Apps  ", "  Recent  ", "  New File  ", "  Convert  "]
        x = 4
        for i, tab in enumerate(tabs):
            pair = curses.color_pair(2) if i == self.tab else curses.color_pair(8)
            try: stdscr.addstr(header_h, x, tab, pair)
            except: pass
            x += len(tab) + 2
        try: stdscr.addstr(header_h + 1, 0, "─" * w, curses.color_pair(8))
        except: pass

        content_y = header_h + 2

        if self.tab == 0:  # Apps
            for i, app in enumerate(SUITE_APPS):
                y = content_y + i * 2
                if y >= h - 3: break
                is_sel = (i == self.selected)
                marker = "▶ " if is_sel else "  "
                line = f"  {marker}{app['icon']}  {app['name']:<16} {app['desc']}"
                pair = curses.color_pair(4) if is_sel else curses.color_pair(1)
                try: stdscr.addstr(y, 0, line[:w].ljust(w-1)[:w-1], pair)
                except: pass

        elif self.tab == 1:  # Recent
            if not self.recent:
                try: stdscr.addstr(content_y+2, 4, "No recent files.", curses.color_pair(6))
                except: pass
            for i, rec in enumerate(self.recent):
                y = content_y + i * 2
                if y >= h - 3: break
                is_sel = (i == self.selected)
                pair   = curses.color_pair(4) if is_sel else curses.color_pair(1)
                marker = "▶ " if is_sel else "  "
                ts = rec.get("time", "")[:10]
                line = f"  {marker}{rec.get('app','?'):<14}  {ts}  {os.path.basename(rec.get('path',''))}"
                try: stdscr.addstr(y, 0, line[:w].ljust(w-1)[:w-1], pair)
                except: pass

        elif self.tab == 2:  # New file
            templates = [
                ("Blank Document",    ".txt"),
                ("Markdown Document", ".md"),
                ("Spreadsheet",       ".csv"),
                ("Presentation",      ".json"),
                ("Letter Template",   ".txt"),
                ("Report Template",   ".txt"),
            ]
            try: stdscr.addstr(content_y, 4, "Choose template:", curses.color_pair(3))
            except: pass
            for i, (name, ext) in enumerate(templates):
                y = content_y + 2 + i * 2
                is_sel = (i == self.selected)
                marker = "▶ " if is_sel else "  "
                pair   = curses.color_pair(4) if is_sel else curses.color_pair(1)
                try: stdscr.addstr(y, 2, f"  {marker}{name:<30} ({ext})", pair)
                except: pass

        # Status / help
        help_txt = " Tab:Switch tabs  ↑↓:Navigate  Enter:Open  O:Open file  Q:Quit"
        stat = self.status or help_txt
        try: stdscr.addstr(h-2, 0, stat[:w].ljust(w-1)[:w-1], curses.color_pair(7))
        except: pass
        try: stdscr.addstr(h-1, 0, f" NeonWPS v{VERSION} — NeonOS Office Suite", curses.color_pair(8))
        except: pass

        stdscr.refresh()

    def handle_key(self, key: int, stdscr) -> bool:
        max_items = (len(SUITE_APPS) if self.tab == 0
                     else len(self.recent) if self.tab == 1
                     else 6)

        if key in (ord("q"), ord("Q")): return False
        elif key == ord("\t"):
            self.tab     = (self.tab + 1) % 4
            self.selected = 0
        elif key == curses.KEY_UP:
            self.selected = max(0, self.selected - 1)
        elif key == curses.KEY_DOWN:
            self.selected = min(max_items - 1, self.selected + 1)

        elif key in (10, 13):  # Enter
            if self.tab == 0:
                app = SUITE_APPS[self.selected]
                curses.endwin()
                launch_app(app)
                curses.wrapper(self.run_after_launch)
            elif self.tab == 1 and self.recent:
                rec = self.recent[self.selected]
                app = next((a for a in SUITE_APPS if a["name"] == rec.get("app")), SUITE_APPS[0])
                curses.endwin()
                launch_app(app, rec["path"])
                curses.wrapper(self.run_after_launch)
            elif self.tab == 2:
                # Create new from template
                names = ["", ".md", ".csv", ".json", "_letter.txt", "_report.txt"]
                app_map = [0, 0, 1, 2, 0, 0]
                app   = SUITE_APPS[app_map[self.selected]]
                curses.echo()
                h, w = stdscr.getmaxyx()
                stdscr.addstr(h-1, 0, "Filename: ")
                fname = stdscr.getstr(h-1, 10, 40).decode().strip()
                curses.noecho()
                if fname:
                    ext = names[self.selected] if not os.path.splitext(fname)[1] else ""
                    path = fname + ext
                    # Create empty file
                    with open(path, "w") as f:
                        f.write("")
                    curses.endwin()
                    launch_app(app, path)
                    curses.wrapper(self.run_after_launch)

        elif key == ord("o") or key == ord("O"):
            # Open file
            curses.echo()
            h, w = stdscr.getmaxyx()
            stdscr.addstr(h-1, 0, "Open file: " + " " * 40)
            path = stdscr.getstr(h-1, 11, 50).decode().strip()
            curses.noecho()
            if path and os.path.exists(path):
                app = detect_app(path) or SUITE_APPS[0]
                curses.endwin()
                launch_app(app, path)
                curses.wrapper(self.run_after_launch)
            elif path:
                self.status = f"File not found: {path}"

        return True

    def run_after_launch(self, stdscr):
        """Reinitialize after returning from app"""
        self.recent = load_recent()
        self.run_loop(stdscr)

    def run_loop(self, stdscr):
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE,   -1)
        curses.init_pair(2, curses.COLOR_BLACK,   curses.COLOR_CYAN)
        curses.init_pair(3, curses.COLOR_CYAN,    -1)
        curses.init_pair(4, curses.COLOR_BLACK,   curses.COLOR_BLUE)
        curses.init_pair(5, curses.COLOR_MAGENTA, -1)
        curses.init_pair(6, curses.COLOR_GREEN,   -1)
        curses.init_pair(7, curses.COLOR_WHITE,   curses.COLOR_BLACK)
        curses.init_pair(8, curses.COLOR_BLUE,    -1)
        curses.curs_set(0)
        stdscr.keypad(True)
        while True:
            self.draw(stdscr)
            key = stdscr.getch()
            if not self.handle_key(key, stdscr):
                break

    def run(self, stdscr):
        self.run_loop(stdscr)


def main():
    parser = argparse.ArgumentParser(description="NeonOS NeonWPS Office Suite")
    parser.add_argument("file", nargs="?", help="File to open directly")
    parser.add_argument("--convert", nargs=2, metavar=("FILE", "EXT"),
                        help="Convert file: --convert doc.txt .html")
    args = parser.parse_args()

    if args.convert:
        src, ext = args.convert
        if not ext.startswith("."): ext = "." + ext
        if convert_document(src, ext):
            print(f"Converted: {src} → {os.path.splitext(src)[0]+ext}")
        else:
            print(f"Conversion failed: {src} → {ext}")
        sys.exit(0)

    if args.file:
        app = detect_app(args.file)
        if app:
            print(f"Opening with {app['name']}...")
            launch_app(app, args.file)
        sys.exit(0)

    launcher = WPSLauncher()
    try:
        curses.wrapper(launcher.run)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
