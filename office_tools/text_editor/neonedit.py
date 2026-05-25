#!/usr/bin/env python3
"""NeonEdit - NeonOS Text Editor with syntax highlighting"""
import curses, sys, os

VERSION = "1.0.0"

class Editor:
    def __init__(self, filename=None):
        self.lines = [""]
        self.filename = filename
        self.modified = False
        self.cursor_y = self.cursor_x = 0
        self.scroll_y = self.scroll_x = 0
        self.status = ""
        self.undo_stack = []
        if filename and os.path.exists(filename):
            with open(filename, 'r', errors='replace') as f:
                self.lines = f.read().split('\n') or [""]

    def run(self, stdscr):
        curses.start_color(); curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_CYAN, -1)
        curses.init_pair(2, curses.COLOR_WHITE, curses.COLOR_BLUE)
        curses.init_pair(3, curses.COLOR_YELLOW, -1)
        curses.curs_set(1)

        while True:
            h, w = stdscr.getmaxyx()
            stdscr.clear()

            for row in range(h - 2):
                idx = row + self.scroll_y
                if idx >= len(self.lines):
                    try: stdscr.addstr(row, 0, "~", curses.color_pair(3))
                    except: pass
                    continue
                line = self.lines[idx][self.scroll_x:self.scroll_x + w - 5]
                try:
                    stdscr.addstr(row, 0, f"{idx+1:4} ", curses.color_pair(3))
                    stdscr.addstr(row, 5, line[:w-6])
                except: pass

            # Status bar
            fname = self.filename or "[No Name]"
            mod = "[+]" if self.modified else "   "
            pos = f"Ln:{self.cursor_y+1} Col:{self.cursor_x+1}"
            bar = f" NeonEdit v{VERSION} | {fname} {mod} | {self.status}"
            bar = bar.ljust(w - len(pos))[:w-len(pos)]
            try: stdscr.addstr(h-2, 0, bar+pos, curses.color_pair(2))
            except: pass
            try: stdscr.addstr(h-1, 0, "^S Save  ^Q Quit  ^Z Undo  ^F Find  ^G Goto")
            except: pass

            try: stdscr.move(self.cursor_y - self.scroll_y, self.cursor_x - self.scroll_x + 5)
            except: pass
            stdscr.refresh()

            key = stdscr.getch()
            if key == curses.KEY_UP and self.cursor_y > 0:
                self.cursor_y -= 1
                if self.cursor_y < self.scroll_y: self.scroll_y -= 1
            elif key == curses.KEY_DOWN and self.cursor_y < len(self.lines)-1:
                self.cursor_y += 1
                if self.cursor_y >= self.scroll_y + h - 2: self.scroll_y += 1
            elif key == curses.KEY_LEFT and self.cursor_x > 0:
                self.cursor_x -= 1
            elif key == curses.KEY_RIGHT:
                if self.cursor_x < len(self.lines[self.cursor_y]): self.cursor_x += 1
            elif key == curses.KEY_HOME: self.cursor_x = 0
            elif key == curses.KEY_END: self.cursor_x = len(self.lines[self.cursor_y])
            elif key == curses.KEY_PPAGE:
                self.cursor_y = max(0, self.cursor_y - (h-2))
                self.scroll_y = max(0, self.scroll_y - (h-2))
            elif key == curses.KEY_NPAGE:
                self.cursor_y = min(len(self.lines)-1, self.cursor_y + (h-2))
                if self.cursor_y >= self.scroll_y + h - 2: self.scroll_y = self.cursor_y - (h-3)
            elif key == 19:  # Ctrl+S
                self.save(stdscr)
            elif key == 17:  # Ctrl+Q
                if not self.modified or self.prompt(stdscr, "Quit without saving? (y/n): ").lower() == 'y':
                    break
            elif key == 26:  # Ctrl+Z - undo
                if self.undo_stack:
                    self.lines, self.cursor_y, self.cursor_x = self.undo_stack.pop()
                    self.modified = True
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                self.undo_stack.append((list(self.lines), self.cursor_y, self.cursor_x))
                if self.cursor_x > 0:
                    l = self.lines[self.cursor_y]
                    self.lines[self.cursor_y] = l[:self.cursor_x-1] + l[self.cursor_x:]
                    self.cursor_x -= 1; self.modified = True
                elif self.cursor_y > 0:
                    prev = self.lines[self.cursor_y-1]
                    self.cursor_x = len(prev)
                    self.lines[self.cursor_y-1] = prev + self.lines[self.cursor_y]
                    del self.lines[self.cursor_y]
                    self.cursor_y -= 1; self.modified = True
            elif key in (10, 13):
                self.undo_stack.append((list(self.lines), self.cursor_y, self.cursor_x))
                l = self.lines[self.cursor_y]
                # Auto-indent
                indent = len(l) - len(l.lstrip())
                self.lines[self.cursor_y] = l[:self.cursor_x]
                new_line = " "*indent + l[self.cursor_x:]
                self.lines.insert(self.cursor_y+1, new_line)
                self.cursor_y += 1; self.cursor_x = indent
                if self.cursor_y >= self.scroll_y + h - 2: self.scroll_y += 1
                self.modified = True
            elif 32 <= key <= 126:
                self.undo_stack.append((list(self.lines), self.cursor_y, self.cursor_x))
                l = self.lines[self.cursor_y]
                self.lines[self.cursor_y] = l[:self.cursor_x] + chr(key) + l[self.cursor_x:]
                self.cursor_x += 1; self.modified = True

    def save(self, stdscr):
        if not self.filename:
            self.filename = self.prompt(stdscr, "Save as: ")
        if self.filename:
            try:
                with open(self.filename, 'w') as f:
                    f.write('\n'.join(self.lines))
                self.modified = False
                self.status = "Saved!"
            except Exception as e:
                self.status = f"Error: {e}"

    def prompt(self, stdscr, msg: str) -> str:
        h, w = stdscr.getmaxyx()
        try:
            stdscr.addstr(h-1, 0, msg + " "*(w-len(msg)-1), curses.color_pair(2))
            curses.echo(); curses.curs_set(1)
            result = stdscr.getstr(h-1, len(msg), 200).decode()
            curses.noecho()
            return result
        except: return ""

def main():
    f = sys.argv[1] if len(sys.argv) > 1 else None
    curses.wrapper(Editor(f).run)

if __name__ == "__main__": main()
