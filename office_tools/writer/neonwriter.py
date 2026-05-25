#!/usr/bin/env python3
"""
NeonOS NeonWriter - Full-Featured Word Processor
Like Microsoft Word — documents, formatting, templates, export
"""

import curses
import os
import sys
import re
import json
import argparse
import time
from typing import List, Dict, Optional, Tuple
from datetime import datetime

VERSION = "1.0.0"

# ── File format support ────────────────────────────────────────────
def load_file(path: str) -> List[str]:
    if not os.path.exists(path):
        return [""]
    try:
        with open(path, "r", errors="replace") as f:
            lines = f.read().split("\n")
            return lines if lines else [""]
    except Exception:
        return ["[Error reading file]"]

def save_file(path: str, lines: List[str]) -> bool:
    try:
        with open(path, "w") as f:
            f.write("\n".join(lines))
        return True
    except Exception:
        return False

def export_html(path: str, lines: List[str], title: str = "Document") -> bool:
    html_path = os.path.splitext(path)[0] + ".html"
    try:
        body = ""
        for line in lines:
            escaped = line.replace("&","&amp;").replace("<","&lt;").replace(">","&gt;")
            # Detect headings
            if line.startswith("# "):
                body += f"<h1>{escaped[2:]}</h1>\n"
            elif line.startswith("## "):
                body += f"<h2>{escaped[3:]}</h2>\n"
            elif line.startswith("### "):
                body += f"<h3>{escaped[4:]}</h3>\n"
            elif line.startswith("---") or line.startswith("==="):
                body += "<hr>\n"
            elif not line.strip():
                body += "<br>\n"
            else:
                # Bold **text**, italic *text*
                escaped = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", escaped)
                escaped = re.sub(r"\*(.+?)\*",     r"<i>\1</i>", escaped)
                escaped = re.sub(r"__(.+?)__",     r"<u>\1</u>", escaped)
                body += f"<p>{escaped}</p>\n"

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>{title}</title>
  <style>
    body {{ font-family: 'Georgia', serif; max-width: 800px; margin: 40px auto;
            line-height: 1.7; color: #222; padding: 0 20px; }}
    h1 {{ font-size: 2em; border-bottom: 2px solid #333; padding-bottom: 6px; }}
    h2 {{ font-size: 1.5em; color: #444; }}
    h3 {{ font-size: 1.2em; color: #555; }}
    p  {{ margin: 0.8em 0; }}
    hr {{ border: none; border-top: 1px solid #ccc; margin: 20px 0; }}
  </style>
</head>
<body>
{body}
</body>
</html>"""
        with open(html_path, "w") as f:
            f.write(html)
        return True
    except Exception:
        return False

def word_count(lines: List[str]) -> Tuple[int, int, int]:
    """Returns (words, chars, lines)"""
    text = "\n".join(lines)
    words = len(text.split())
    chars = len(text)
    return words, chars, len(lines)

def find_replace(lines: List[str], find: str, replace: str) -> Tuple[List[str], int]:
    count = 0
    new_lines = []
    for line in lines:
        new_line = line.replace(find, replace)
        count += line.count(find)
        new_lines.append(new_line)
    return new_lines, count

# ── Syntax/document highlighting ──────────────────────────────────
def get_line_style(line: str) -> int:
    """Return curses color pair for a line"""
    if line.startswith("# "):   return 3   # yellow — h1
    if line.startswith("## "):  return 4   # cyan — h2
    if line.startswith("### "): return 5   # magenta — h3
    if line.startswith("---") or line.startswith("==="): return 6
    if line.startswith("> "):   return 7   # blockquote
    return 1  # default

# ── Main editor class ──────────────────────────────────────────────
class NeonWriter:
    def __init__(self, filename: Optional[str] = None):
        self.filename  = filename
        self.lines: List[str] = load_file(filename) if filename else [""]
        self.cursor_y  = 0
        self.cursor_x  = 0
        self.scroll_y  = 0
        self.scroll_x  = 0
        self.modified  = False
        self.undo_stack: List[List[str]] = []
        self.redo_stack: List[List[str]] = []
        self.status    = ""
        self.status_time = 0
        self.clipboard = ""
        self.search_term = ""
        self.mode      = "EDIT"  # EDIT / FIND / CMD

    # ── History ───────────────────────────────────────────────────
    def _push_undo(self):
        self.undo_stack.append(list(self.lines))
        if len(self.undo_stack) > 100:
            self.undo_stack.pop(0)
        self.redo_stack.clear()

    def undo(self):
        if self.undo_stack:
            self.redo_stack.append(list(self.lines))
            self.lines = self.undo_stack.pop()
            self._clamp_cursor()
            self.set_status("Undo")

    def redo(self):
        if self.redo_stack:
            self.undo_stack.append(list(self.lines))
            self.lines = self.redo_stack.pop()
            self._clamp_cursor()
            self.set_status("Redo")

    # ── Cursor helpers ────────────────────────────────────────────
    def _clamp_cursor(self):
        self.cursor_y = max(0, min(self.cursor_y, len(self.lines)-1))
        self.cursor_x = max(0, min(self.cursor_x, len(self.lines[self.cursor_y])))

    def current_line(self) -> str:
        return self.lines[self.cursor_y]

    def set_status(self, msg: str):
        self.status = msg
        self.status_time = time.time()

    # ── Editing ───────────────────────────────────────────────────
    def insert_char(self, ch: str):
        self._push_undo()
        line = self.lines[self.cursor_y]
        self.lines[self.cursor_y] = line[:self.cursor_x] + ch + line[self.cursor_x:]
        self.cursor_x += 1
        self.modified = True

    def insert_newline(self):
        self._push_undo()
        line = self.lines[self.cursor_y]
        self.lines[self.cursor_y] = line[:self.cursor_x]
        self.lines.insert(self.cursor_y + 1, line[self.cursor_x:])
        self.cursor_y += 1
        self.cursor_x  = 0
        self.modified  = True

    def backspace(self):
        if self.cursor_x > 0:
            self._push_undo()
            line = self.lines[self.cursor_y]
            self.lines[self.cursor_y] = line[:self.cursor_x-1] + line[self.cursor_x:]
            self.cursor_x -= 1
            self.modified  = True
        elif self.cursor_y > 0:
            self._push_undo()
            prev = self.lines[self.cursor_y - 1]
            self.cursor_x = len(prev)
            self.lines[self.cursor_y-1] = prev + self.lines[self.cursor_y]
            self.lines.pop(self.cursor_y)
            self.cursor_y -= 1
            self.modified  = True

    def delete_char(self):
        line = self.lines[self.cursor_y]
        if self.cursor_x < len(line):
            self._push_undo()
            self.lines[self.cursor_y] = line[:self.cursor_x] + line[self.cursor_x+1:]
            self.modified = True
        elif self.cursor_y < len(self.lines) - 1:
            self._push_undo()
            self.lines[self.cursor_y] += self.lines[self.cursor_y + 1]
            self.lines.pop(self.cursor_y + 1)
            self.modified = True

    def delete_line(self):
        if len(self.lines) > 1:
            self._push_undo()
            self.clipboard = self.lines[self.cursor_y]
            self.lines.pop(self.cursor_y)
            if self.cursor_y >= len(self.lines):
                self.cursor_y = len(self.lines) - 1
            self.cursor_x = 0
            self.modified = True
            self.set_status("Line cut to clipboard")

    def paste_line(self):
        if self.clipboard:
            self._push_undo()
            self.lines.insert(self.cursor_y + 1, self.clipboard)
            self.cursor_y += 1
            self.modified  = True
            self.set_status("Pasted")

    def goto_line(self, n: int):
        self.cursor_y = max(0, min(n - 1, len(self.lines) - 1))
        self.cursor_x = 0

    def find_next(self, term: str):
        if not term: return
        start = self.cursor_y
        for i in range(len(self.lines)):
            idx = (start + i) % len(self.lines)
            col = self.lines[idx].find(term, self.cursor_x + 1 if i == 0 else 0)
            if col >= 0:
                self.cursor_y = idx
                self.cursor_x = col
                self.set_status(f"Found '{term}' at line {idx+1}")
                return
        self.set_status(f"'{term}' not found")

    # ── Template insertion ────────────────────────────────────────
    def insert_template(self, template_name: str):
        templates = {
            "letter": [
                f"[Your Name]", "[Your Address]", "[City, State ZIP]",
                f"[Date: {datetime.now().strftime('%B %d, %Y')}]", "",
                "[Recipient Name]", "[Recipient Address]", "", "Dear [Name],", "",
                "[Body paragraph 1]", "", "[Body paragraph 2]", "",
                "Sincerely,", "", "[Your Name]"
            ],
            "report": [
                "# Report Title", "", f"**Date:** {datetime.now().strftime('%Y-%m-%d')}",
                "**Author:** [Name]", "**Version:** 1.0", "",
                "## Executive Summary", "", "[Summary text]", "",
                "## Introduction", "", "[Introduction text]", "",
                "## Findings", "", "[Findings text]", "",
                "## Conclusion", "", "[Conclusion text]", "",
                "## References", "", "1. [Reference 1]",
            ],
            "meeting": [
                f"# Meeting Notes — {datetime.now().strftime('%Y-%m-%d')}",
                "", "**Attendees:** [Names]",
                "**Location:** [Location]",
                "**Duration:** [Start] — [End]", "",
                "## Agenda", "", "1. [Item 1]", "2. [Item 2]", "",
                "## Discussion", "", "[Notes]", "",
                "## Action Items", "", "- [ ] [Task] — [Owner] — [Due Date]", "",
                "## Next Meeting", "", "[Date/Time]",
            ],
        }
        tmpl = templates.get(template_name, [])
        if tmpl:
            self._push_undo()
            for i, line in enumerate(tmpl):
                self.lines.insert(self.cursor_y + i + 1, line)
            self.modified = True
            self.set_status(f"Template '{template_name}' inserted")

    # ── Save / Export ─────────────────────────────────────────────
    def save(self, path: Optional[str] = None) -> bool:
        target = path or self.filename
        if not target:
            self.set_status("No filename — use Ctrl+Shift+S to save as")
            return False
        if save_file(target, self.lines):
            self.filename = target
            self.modified = False
            self.set_status(f"Saved: {target}")
            return True
        else:
            self.set_status("ERROR: Could not save!")
            return False

    # ── Rendering ─────────────────────────────────────────────────
    def draw(self, stdscr):
        h, w = stdscr.getmaxyx()
        stdscr.clear()

        # Scroll adjustment
        if self.cursor_y < self.scroll_y:
            self.scroll_y = self.cursor_y
        if self.cursor_y >= self.scroll_y + h - 3:
            self.scroll_y = self.cursor_y - h + 4
        if self.cursor_x < self.scroll_x:
            self.scroll_x = self.cursor_x
        if self.cursor_x >= self.scroll_x + w - 6:
            self.scroll_x = self.cursor_x - w + 7

        # Document area
        for row in range(h - 3):
            lnum = row + self.scroll_y
            if lnum >= len(self.lines):
                try: stdscr.addstr(row, 0, "~", curses.color_pair(8))
                except: pass
                continue
            line = self.lines[lnum]
            style = get_line_style(line)
            display = line[self.scroll_x:self.scroll_x + w - 6]
            try:
                stdscr.addstr(row, 0, f"{lnum+1:4} ", curses.color_pair(8))
                stdscr.addstr(row, 5, display[:w-6], curses.color_pair(style))
            except: pass

        # Status bar (second to last row)
        words, chars, lcount = word_count(self.lines)
        fname   = os.path.basename(self.filename) if self.filename else "[New Document]"
        mod_str = " ●" if self.modified else ""
        pos_str = f"Ln {self.cursor_y+1}/{lcount}  Col {self.cursor_x+1}  {words}w {chars}c"
        bar_left = f" NeonWriter v{VERSION} | {fname}{mod_str}"
        bar_pad  = w - len(pos_str) - 1
        bar_line = f"{bar_left:{bar_pad}}{pos_str}"[:w]
        try: stdscr.addstr(h-3, 0, bar_line, curses.color_pair(2))
        except: pass

        # Status message / mode bar
        if self.mode == "FIND":
            prompt = f" FIND: {self.search_term}_"
            try: stdscr.addstr(h-2, 0, prompt[:w], curses.color_pair(9))
            except: pass
        else:
            status_msg = self.status if (time.time() - self.status_time < 4) else ""
            help_str = " ^S Save  ^Q Quit  ^Z Undo  ^F Find  ^G Goto  ^K CutLine  ^T Template  ^E Export"
            try: stdscr.addstr(h-2, 0, (status_msg or help_str)[:w])
            except: pass

        # Command line
        try: stdscr.addstr(h-1, 0, " " * (w-1))
        except: pass

        # Position cursor
        cy = self.cursor_y - self.scroll_y
        cx = self.cursor_x - self.scroll_x + 5
        try: stdscr.move(max(0, min(cy, h-4)), max(0, min(cx, w-1)))
        except: pass
        stdscr.refresh()

    # ── Input handling ─────────────────────────────────────────────
    def handle_key(self, key: int, stdscr) -> bool:
        h, w = stdscr.getmaxyx()

        # FIND mode
        if self.mode == "FIND":
            if key == 27:  # ESC
                self.mode = "EDIT"; self.search_term = ""
            elif key in (10, 13):  # Enter
                self.find_next(self.search_term)
                self.mode = "EDIT"
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                self.search_term = self.search_term[:-1]
            elif 32 <= key < 127:
                self.search_term += chr(key)
            return True

        # Navigation
        if key == curses.KEY_UP:
            if self.cursor_y > 0:
                self.cursor_y -= 1
                self.cursor_x = min(self.cursor_x, len(self.lines[self.cursor_y]))
        elif key == curses.KEY_DOWN:
            if self.cursor_y < len(self.lines) - 1:
                self.cursor_y += 1
                self.cursor_x = min(self.cursor_x, len(self.lines[self.cursor_y]))
        elif key == curses.KEY_LEFT:
            if self.cursor_x > 0: self.cursor_x -= 1
            elif self.cursor_y > 0:
                self.cursor_y -= 1
                self.cursor_x = len(self.lines[self.cursor_y])
        elif key == curses.KEY_RIGHT:
            line = self.lines[self.cursor_y]
            if self.cursor_x < len(line): self.cursor_x += 1
            elif self.cursor_y < len(self.lines)-1:
                self.cursor_y += 1; self.cursor_x = 0
        elif key == curses.KEY_HOME:
            self.cursor_x = 0
        elif key == curses.KEY_END:
            self.cursor_x = len(self.lines[self.cursor_y])
        elif key == curses.KEY_PPAGE:  # Page Up
            self.cursor_y = max(0, self.cursor_y - (h - 4))
            self.cursor_x = min(self.cursor_x, len(self.lines[self.cursor_y]))
        elif key == curses.KEY_NPAGE:  # Page Down
            self.cursor_y = min(len(self.lines)-1, self.cursor_y + (h - 4))
            self.cursor_x = min(self.cursor_x, len(self.lines[self.cursor_y]))
        elif key == curses.KEY_DC:
            self.delete_char()

        # Ctrl combinations
        elif key == 19:  # Ctrl+S
            self.save()
        elif key == 17:  # Ctrl+Q
            if self.modified:
                self.set_status("Unsaved changes! Press Ctrl+Q again to quit")
                self._quit_confirm = getattr(self, "_quit_confirm", 0) + 1
                if self._quit_confirm < 2: return True
            return False
        elif key == 26:  # Ctrl+Z
            self.undo()
        elif key == 25:  # Ctrl+Y
            self.redo()
        elif key == 6:   # Ctrl+F
            self.mode = "FIND"; self.search_term = ""
        elif key == 7:   # Ctrl+G  goto line
            curses.echo()
            h2, w2 = stdscr.getmaxyx()
            stdscr.addstr(h2-1, 0, "Goto line: " + " " * 10)
            try:
                s = stdscr.getstr(h2-1, 11, 6).decode()
                self.goto_line(int(s))
            except: pass
            curses.noecho()
        elif key == 11:  # Ctrl+K cut line
            self.delete_line()
        elif key == 22:  # Ctrl+V paste
            self.paste_line()
        elif key == 5:   # Ctrl+E export HTML
            if self.filename:
                title = os.path.basename(self.filename)
                if export_html(self.filename, self.lines, title):
                    self.set_status(f"Exported: {os.path.splitext(self.filename)[0]}.html")
                else:
                    self.set_status("Export failed!")
            else:
                self.set_status("Save file first before exporting")
        elif key == 20:  # Ctrl+T template
            curses.echo()
            h2, w2 = stdscr.getmaxyx()
            stdscr.addstr(h2-1, 0, "Template (letter/report/meeting): " + " " * 10)
            try:
                name = stdscr.getstr(h2-1, 34, 10).decode().strip()
                self.insert_template(name)
            except: pass
            curses.noecho()

        # Word count Ctrl+W
        elif key == 23:
            w_, c, l = word_count(self.lines)
            self.set_status(f"Words: {w_}  Chars: {c}  Lines: {l}")

        # Regular character input
        elif key in (10, 13):   self.insert_newline()
        elif key in (curses.KEY_BACKSPACE, 127, 8): self.backspace()
        elif key == 9:  self.insert_char("    ")  # Tab = 4 spaces
        elif 32 <= key < 127:   self.insert_char(chr(key))

        self._quit_confirm = 0
        return True

    # ── Main loop ─────────────────────────────────────────────────
    def run(self, stdscr):
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE,   -1)           # normal
        curses.init_pair(2, curses.COLOR_BLACK,   curses.COLOR_CYAN)   # status bar
        curses.init_pair(3, curses.COLOR_YELLOW,  -1)           # H1
        curses.init_pair(4, curses.COLOR_CYAN,    -1)           # H2
        curses.init_pair(5, curses.COLOR_MAGENTA, -1)           # H3
        curses.init_pair(6, curses.COLOR_WHITE,   -1)           # HR
        curses.init_pair(7, curses.COLOR_GREEN,   -1)           # blockquote
        curses.init_pair(8, curses.COLOR_BLUE,    -1)           # line numbers / tilde
        curses.init_pair(9, curses.COLOR_BLACK,   curses.COLOR_YELLOW) # find bar
        curses.curs_set(1)
        stdscr.keypad(True)

        running = True
        while running:
            self.draw(stdscr)
            key = stdscr.getch()
            running = self.handle_key(key, stdscr)


def main():
    parser = argparse.ArgumentParser(description="NeonOS NeonWriter — Word Processor")
    parser.add_argument("file", nargs="?", help="File to open")
    parser.add_argument("--export-html", action="store_true",
                        help="Export file to HTML and exit")
    args = parser.parse_args()

    if args.export_html and args.file:
        lines = load_file(args.file)
        title = os.path.basename(args.file)
        if export_html(args.file, lines, title):
            print(f"Exported: {os.path.splitext(args.file)[0]}.html")
        else:
            print("Export failed")
        sys.exit(0)

    writer = NeonWriter(args.file)
    try:
        curses.wrapper(writer.run)
    except KeyboardInterrupt:
        pass
    finally:
        if writer.modified:
            print(f"\nUnsaved changes in '{writer.filename or 'new document'}'")
            if input("Save before exit? [y/N] ").lower() == "y":
                if not writer.filename:
                    writer.filename = input("Filename: ").strip()
                writer.save()


if __name__ == "__main__":
    main()
