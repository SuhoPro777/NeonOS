#!/usr/bin/env python3
"""
NeonOS NeonFiles - Terminal File Manager (like GNOME Files / Finder)
Browse, copy, move, delete, preview files with a dual-pane interface
"""

import curses
import os
import sys
import shutil
import stat
import time
import subprocess
import argparse
from typing import List, Optional, Tuple
from datetime import datetime

VERSION = "1.0.0"

# File type icons (ASCII-safe fallbacks)
FILE_ICONS = {
    # Folders
    "dir":   "📁",
    # Documents
    ".txt":  "📄", ".md":  "📝", ".pdf": "📕",
    ".doc":  "📘", ".docx":"📘", ".nw":  "📝",
    # Spreadsheets
    ".csv":  "📊", ".xlsx":"📊", ".nc":  "📊",
    # Presentations
    ".pptx": "📽", ".json":"{}",
    # Images
    ".png":  "🖼", ".jpg": "🖼", ".jpeg":"🖼", ".gif": "🖼", ".bmp": "🖼",
    ".svg":  "🎨",
    # Code
    ".py":   "🐍", ".js":  "📜", ".ts":  "📜",
    ".c":    "⚙",  ".cpp": "⚙",  ".h":   "⚙",
    ".sh":   "🔧", ".bash":"🔧",
    ".html": "🌐", ".css": "🎨",
    # Archives
    ".zip":  "📦", ".tar": "📦", ".gz":  "📦",
    ".7z":   "📦", ".rar": "📦",
    # Media
    ".mp3":  "🎵", ".mp4": "🎬", ".wav": "🎵",
    ".avi":  "🎬", ".mkv": "🎬",
    # System
    ".log":  "📋", ".conf":"⚙",  ".cfg": "⚙",
    ".iso":  "💿",
    # Executables
    ".exe":  "💾", ".bin": "💾", ".so":  "🔩",
    # Default
    "file":  "📄",
}

def get_icon(path: str, is_dir: bool) -> str:
    if is_dir: return FILE_ICONS["dir"]
    ext = os.path.splitext(path)[1].lower()
    return FILE_ICONS.get(ext, FILE_ICONS["file"])

def human_size(size: int) -> str:
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if size < 1024: return f"{size:.0f}{unit}"
        size /= 1024
    return f"{size:.1f}PB"

def file_perms(mode: int) -> str:
    perms = ""
    for who in (stat.S_IRUSR, stat.S_IWUSR, stat.S_IXUSR,
                stat.S_IRGRP, stat.S_IWGRP, stat.S_IXGRP,
                stat.S_IROTH, stat.S_IWOTH, stat.S_IXOTH):
        perms += "+" if mode & who else "-"
    return perms

class FileEntry:
    def __init__(self, name: str, path: str):
        self.name = name
        self.path = path
        try:
            st = os.stat(path)
            self.is_dir  = os.path.isdir(path)
            self.size    = st.st_size if not self.is_dir else 0
            self.mtime   = st.st_mtime
            self.mode    = st.st_mode
            self.perms   = file_perms(st.st_mode)
            self.mtime_str = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M")
        except Exception:
            self.is_dir  = False
            self.size    = 0
            self.mtime   = 0
            self.mode    = 0
            self.perms   = "---------"
            self.mtime_str = "?"

    def display_name(self) -> str:
        icon = get_icon(self.path, self.is_dir)
        return f"{icon} {self.name}"


class FilePanel:
    """Single file browser panel"""
    def __init__(self, path: str):
        self.path     = os.path.abspath(path)
        self.entries: List[FileEntry] = []
        self.selected = 0
        self.scroll   = 0
        self.filter   = ""
        self.sort_by  = "name"   # name / size / date / type
        self.sort_rev = False
        self.marked: set = set()  # marked entries for operations
        self.refresh()

    def refresh(self):
        entries = []
        try:
            # Parent directory entry
            if self.path != "/":
                entries.append(FileEntry("..", os.path.dirname(self.path)))
            for name in os.listdir(self.path):
                if self.filter and self.filter.lower() not in name.lower():
                    continue
                full = os.path.join(self.path, name)
                try:
                    entries.append(FileEntry(name, full))
                except:
                    pass
        except PermissionError:
            pass

        # Sort
        dirs  = [e for e in entries if e.is_dir]
        files = [e for e in entries if not e.is_dir]

        def sort_key(e):
            if   self.sort_by == "name": return e.name.lower()
            elif self.sort_by == "size": return e.size
            elif self.sort_by == "date": return e.mtime
            elif self.sort_by == "type": return os.path.splitext(e.name)[1].lower()
            return e.name.lower()

        dirs.sort(key=sort_key, reverse=self.sort_rev)
        files.sort(key=sort_key, reverse=self.sort_rev)

        # Keep .. at top
        dotdot = [e for e in dirs if e.name == ".."]
        others = [e for e in dirs if e.name != ".."]
        self.entries = dotdot + others + files

        self.selected = min(self.selected, max(0, len(self.entries)-1))

    def current(self) -> Optional[FileEntry]:
        if self.entries and 0 <= self.selected < len(self.entries):
            return self.entries[self.selected]
        return None

    def enter(self) -> bool:
        entry = self.current()
        if entry and entry.is_dir:
            self.path = entry.path
            self.selected = 0
            self.scroll   = 0
            self.marked.clear()
            self.refresh()
            return True
        return False

    def go_up(self):
        parent = os.path.dirname(self.path)
        if parent != self.path:
            self.path = parent
            self.selected = 0
            self.scroll   = 0
            self.marked.clear()
            self.refresh()

    def toggle_mark(self):
        entry = self.current()
        if entry and entry.name != "..":
            if entry.path in self.marked:
                self.marked.discard(entry.path)
            else:
                self.marked.add(entry.path)

    def disk_usage(self) -> str:
        try:
            total, used, free = shutil.disk_usage(self.path)
            return f"Free: {human_size(free)} / Total: {human_size(total)}"
        except:
            return ""


class NeonFiles:
    def __init__(self, start_path: str = "."):
        self.left   = FilePanel(start_path)
        self.right  = FilePanel(os.path.expanduser("~"))
        self.active = "left"   # left / right
        self.status = ""
        self.status_t = 0
        self.clipboard: List[str] = []
        self.clip_op  = ""  # copy / cut
        self.search_mode = False
        self.search_buf  = ""
        self.preview_mode = False

    def set_status(self, msg: str):
        self.status   = msg
        self.status_t = time.time()

    def panel(self) -> FilePanel:
        return self.left if self.active == "left" else self.right

    def other_panel(self) -> FilePanel:
        return self.right if self.active == "left" else self.left

    def draw_panel(self, stdscr, panel: FilePanel, x: int, y: int,
                    panel_w: int, panel_h: int, is_active: bool):
        h_color = curses.color_pair(2) if is_active else curses.color_pair(8)
        # Header
        path_display = panel.path[:panel_w-2]
        try: stdscr.addstr(y, x, f" {path_display} ".ljust(panel_w)[:panel_w], h_color)
        except: pass

        # Column headers
        col_hdr = f" {'Name':<{panel_w-28}} {'Size':>8}  {'Modified'}"
        try: stdscr.addstr(y+1, x, col_hdr[:panel_w], curses.color_pair(7))
        except: pass

        # Separator
        try: stdscr.addstr(y+2, x, "─" * panel_w, curses.color_pair(8))
        except: pass

        visible = panel_h - 5
        # Scroll adjustment
        if panel.selected < panel.scroll:
            panel.scroll = panel.selected
        if panel.selected >= panel.scroll + visible:
            panel.scroll = panel.selected - visible + 1

        for i, entry in enumerate(panel.entries[panel.scroll:panel.scroll+visible]):
            row_y  = y + 3 + i
            eidx   = i + panel.scroll
            is_sel = (eidx == panel.selected) and is_active
            is_marked = entry.path in panel.marked

            name_col = panel_w - 20
            icon_name = get_icon(entry.path, entry.is_dir) + " " + entry.name
            name_disp = icon_name[:name_col-1].ljust(name_col)
            size_disp = (human_size(entry.size) if not entry.is_dir else "<DIR>").rjust(8)

            line = f" {name_disp}{size_disp}  {entry.mtime_str[:12]}"

            if is_sel:
                pair = curses.color_pair(4)
            elif is_marked:
                pair = curses.color_pair(5)
            elif entry.is_dir:
                pair = curses.color_pair(3)
            else:
                pair = curses.color_pair(1)

            try: stdscr.addstr(row_y, x, line[:panel_w].ljust(panel_w)[:panel_w], pair)
            except: pass

        # Footer
        footer = f" {len(panel.entries)} items  {panel.disk_usage()}"
        try: stdscr.addstr(y + panel_h - 2, x, footer[:panel_w], curses.color_pair(8))
        except: pass

    def draw_preview(self, stdscr, x: int, y: int, w: int, h: int):
        entry = self.panel().current()
        if not entry: return
        try: stdscr.addstr(y, x, f" PREVIEW: {entry.name} ".ljust(w)[:w], curses.color_pair(2))
        except: pass

        if entry.is_dir:
            try:
                items = os.listdir(entry.path)[:h-3]
                for i, name in enumerate(items):
                    try: stdscr.addstr(y+1+i, x, f"  {name[:w-3]}")
                    except: pass
            except: pass
        else:
            # Text preview
            try:
                with open(entry.path, errors="replace") as f:
                    lines = f.readlines()[:h-2]
                for i, line in enumerate(lines):
                    try: stdscr.addstr(y+1+i, x, line.rstrip()[:w-1])
                    except: pass
            except:
                try: stdscr.addstr(y+2, x, "  [Binary file]", curses.color_pair(6))
                except: pass

    def draw(self, stdscr):
        h, w = stdscr.getmaxyx()
        stdscr.clear()

        # Title bar
        title = f" NeonFiles v{VERSION} — Dual-Pane File Manager "
        try: stdscr.addstr(0, 0, title.ljust(w)[:w], curses.color_pair(3))
        except: pass

        pw = w // 2
        ph = h - 4

        if self.preview_mode:
            # Single pane + preview
            self.draw_panel(stdscr, self.panel(), 0, 1, pw, ph, True)
            self.draw_preview(stdscr, pw, 1, w-pw, ph)
        else:
            # Dual pane
            self.draw_panel(stdscr, self.left,  0,  1, pw,    ph, self.active=="left")
            # Divider
            for dy in range(1, h-3):
                try: stdscr.addstr(dy, pw, "│", curses.color_pair(8))
                except: pass
            self.draw_panel(stdscr, self.right, pw+1, 1, w-pw-1, ph, self.active=="right")

        # Function key bar
        fn_bar = (
            " F1:Help  F2:Rename  F3:View  F4:Edit  F5:Copy  F6:Move  "
            "F7:Mkdir  F8:Delete  F9:Sort  F10:Quit"
        )
        try: stdscr.addstr(h-3, 0, fn_bar[:w].ljust(w-1)[:w-1], curses.color_pair(7))
        except: pass

        # Status / search
        if self.search_mode:
            try: stdscr.addstr(h-2, 0, f" Search: {self.search_buf}_".ljust(w-1)[:w-1], curses.color_pair(9))
            except: pass
        else:
            stat = self.status if (time.time() - self.status_t < 5) else ""
            help2 = " Tab:Switch  Space:Mark  Enter:Open  Backspace:Up  P:Preview  /:Search  Q:Quit"
            try: stdscr.addstr(h-2, 0, (stat or help2)[:w].ljust(w-1)[:w-1])
            except: pass

        # Clipboard info
        if self.clipboard:
            clip_info = f" [{self.clip_op.upper()}] {len(self.clipboard)} item(s) in clipboard"
            try: stdscr.addstr(h-1, 0, clip_info[:w], curses.color_pair(5))
            except: pass

        stdscr.refresh()

    def do_copy(self):
        src_panel = self.panel()
        dst_panel = self.other_panel()
        sources   = list(src_panel.marked) if src_panel.marked else (
                    [src_panel.current().path] if src_panel.current() and src_panel.current().name != ".." else [])
        if not sources:
            self.set_status("Nothing to copy")
            return
        ok = fail = 0
        for src in sources:
            dst = os.path.join(dst_panel.path, os.path.basename(src))
            try:
                if os.path.isdir(src): shutil.copytree(src, dst)
                else: shutil.copy2(src, dst)
                ok += 1
            except Exception as e:
                fail += 1
        src_panel.marked.clear()
        src_panel.refresh(); dst_panel.refresh()
        self.set_status(f"Copied {ok} item(s){f', {fail} failed' if fail else ''}")

    def do_move(self):
        src_panel = self.panel()
        dst_panel = self.other_panel()
        sources   = list(src_panel.marked) if src_panel.marked else (
                    [src_panel.current().path] if src_panel.current() and src_panel.current().name != ".." else [])
        if not sources:
            self.set_status("Nothing to move")
            return
        ok = fail = 0
        for src in sources:
            dst = os.path.join(dst_panel.path, os.path.basename(src))
            try: shutil.move(src, dst); ok += 1
            except: fail += 1
        src_panel.marked.clear()
        src_panel.refresh(); dst_panel.refresh()
        self.set_status(f"Moved {ok} item(s){f', {fail} failed' if fail else ''}")

    def do_delete(self, stdscr):
        panel = self.panel()
        targets = list(panel.marked) if panel.marked else (
                  [panel.current().path] if panel.current() and panel.current().name != ".." else [])
        if not targets: return
        h, w = stdscr.getmaxyx()
        try: stdscr.addstr(h-1, 0, f" Delete {len(targets)} item(s)? [y/N]: ")
        except: pass
        curses.echo()
        try:
            ans = stdscr.getstr(h-1, 36, 2).decode().strip().lower()
        except: ans = ""
        curses.noecho()
        if ans == "y":
            ok = fail = 0
            for t in targets:
                try:
                    if os.path.isdir(t): shutil.rmtree(t)
                    else: os.remove(t)
                    ok += 1
                except: fail += 1
            panel.marked.clear()
            panel.refresh()
            self.set_status(f"Deleted {ok}{f', {fail} failed' if fail else ''}")

    def do_mkdir(self, stdscr):
        h, w = stdscr.getmaxyx()
        try: stdscr.addstr(h-1, 0, " New folder name: ")
        except: pass
        curses.echo()
        try:
            name = stdscr.getstr(h-1, 18, 40).decode().strip()
        except: name = ""
        curses.noecho()
        if name:
            try:
                os.makedirs(os.path.join(self.panel().path, name))
                self.panel().refresh()
                self.set_status(f"Created: {name}")
            except Exception as e:
                self.set_status(f"Error: {e}")

    def do_rename(self, stdscr):
        entry = self.panel().current()
        if not entry or entry.name == "..": return
        h, w = stdscr.getmaxyx()
        try: stdscr.addstr(h-1, 0, f" Rename '{entry.name}' to: ")
        except: pass
        curses.echo()
        try:
            new_name = stdscr.getstr(h-1, 20+len(entry.name), 40).decode().strip()
        except: new_name = ""
        curses.noecho()
        if new_name:
            try:
                new_path = os.path.join(self.panel().path, new_name)
                os.rename(entry.path, new_path)
                self.panel().refresh()
                self.set_status(f"Renamed → {new_name}")
            except Exception as e:
                self.set_status(f"Error: {e}")

    def open_with_app(self, entry: "FileEntry"):
        """Open file with appropriate NeonWPS app"""
        ext = os.path.splitext(entry.name)[1].lower()
        app_map = {
            ".txt": "python3 ../writer/neonwriter.py",
            ".md":  "python3 ../writer/neonwriter.py",
            ".csv": "python3 ../calc/neoncalc.py",
            ".json":"python3 ../impress/neonimpress.py",
            ".pdf": "python3 ../pdf_viewer/neonpdf.py",
        }
        cmd_template = app_map.get(ext, "python3 ../text_editor/neonedit.py")
        cmd = f"{cmd_template} '{entry.path}'"
        curses.endwin()
        os.system(cmd)

    def handle_key(self, key: int, stdscr) -> bool:
        p = self.panel()

        # Search mode
        if self.search_mode:
            if key == 27:
                self.search_mode = False
                self.search_buf  = ""
                p.filter = ""
                p.refresh()
            elif key in (10, 13):
                self.search_mode = False
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                self.search_buf = self.search_buf[:-1]
                p.filter = self.search_buf
                p.refresh()
            elif 32 <= key < 127:
                self.search_buf += chr(key)
                p.filter = self.search_buf
                p.refresh()
            return True

        # Navigation
        if   key == curses.KEY_UP:   p.selected = max(0, p.selected-1)
        elif key == curses.KEY_DOWN: p.selected = min(len(p.entries)-1, p.selected+1)
        elif key == curses.KEY_PPAGE: p.selected = max(0, p.selected - 10)
        elif key == curses.KEY_NPAGE: p.selected = min(len(p.entries)-1, p.selected+10)
        elif key == curses.KEY_HOME: p.selected = 0
        elif key == curses.KEY_END:  p.selected = len(p.entries)-1
        elif key == curses.KEY_LEFT or key == curses.KEY_BACKSPACE or key == ord("u"):
            p.go_up()
        elif key in (curses.KEY_RIGHT, 10, 13):
            entry = p.current()
            if entry:
                if entry.is_dir:
                    p.enter()
                else:
                    self.open_with_app(entry)

        # Tab — switch panels
        elif key == ord("\t"):
            self.active = "right" if self.active == "left" else "left"

        # Space — mark/unmark
        elif key == ord(" "):
            p.toggle_mark()
            p.selected = min(len(p.entries)-1, p.selected+1)

        # Operations
        elif key in (curses.KEY_F5, ord("c")):  self.do_copy()
        elif key in (curses.KEY_F6, ord("m")):  self.do_move()
        elif key in (curses.KEY_F7, ord("k")):  self.do_mkdir(stdscr)
        elif key in (curses.KEY_F8, ord("D")):  self.do_delete(stdscr)
        elif key in (curses.KEY_F2, ord("r")):  self.do_rename(stdscr)

        # Toggle preview
        elif key == ord("p") or key == ord("P"):
            self.preview_mode = not self.preview_mode

        # Sort
        elif key == ord("s"):
            sorts = ["name", "size", "date", "type"]
            idx = sorts.index(p.sort_by) if p.sort_by in sorts else 0
            p.sort_by  = sorts[(idx+1) % len(sorts)]
            p.refresh()
            self.set_status(f"Sorted by: {p.sort_by}")
        elif key == ord("R"):
            p.sort_rev = not p.sort_rev
            p.refresh()

        # Search
        elif key == ord("/"):
            self.search_mode = True
            self.search_buf  = ""

        # Refresh
        elif key == ord("f") or key == curses.KEY_F5:
            p.refresh()
            self.set_status("Refreshed")

        # Properties
        elif key == ord("i"):
            entry = p.current()
            if entry:
                info = (f"{entry.name} | {human_size(entry.size)} | "
                        f"{entry.perms} | {entry.mtime_str}")
                self.set_status(info)

        # Open terminal in current dir
        elif key == ord("t"):
            curses.endwin()
            old_dir = os.getcwd()
            os.chdir(p.path)
            os.system("bash")
            os.chdir(old_dir)

        # Quit
        elif key in (ord("q"), ord("Q"), curses.KEY_F10):
            return False

        return True

    def run(self, stdscr):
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
        curses.init_pair(9, curses.COLOR_BLACK,   curses.COLOR_YELLOW)
        curses.curs_set(0)
        stdscr.keypad(True)

        while True:
            self.draw(stdscr)
            key = stdscr.getch()
            if not self.handle_key(key, stdscr):
                break


def main():
    parser = argparse.ArgumentParser(description="NeonOS NeonFiles — File Manager")
    parser.add_argument("path", nargs="?", default=".", help="Starting directory")
    args = parser.parse_args()

    start = os.path.abspath(args.path)
    if not os.path.isdir(start):
        start = os.path.dirname(start)

    app = NeonFiles(start)
    try:
        curses.wrapper(app.run)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
