#!/usr/bin/env python3
"""
NeonOS NeonImpress - Terminal Presentation Tool (like PowerPoint)
Create, edit, and present slides in the terminal
"""

import curses
import os
import sys
import json
import argparse
import time
from typing import List, Dict, Optional
from datetime import datetime

VERSION = "1.0.0"

SLIDE_THEMES = {
    "neon":     {"bg": curses.COLOR_BLACK,  "title": curses.COLOR_CYAN,
                  "body": curses.COLOR_WHITE, "accent": curses.COLOR_MAGENTA},
    "dark":     {"bg": curses.COLOR_BLACK,  "title": curses.COLOR_YELLOW,
                  "body": curses.COLOR_WHITE, "accent": curses.COLOR_GREEN},
    "light":    {"bg": curses.COLOR_WHITE,  "title": curses.COLOR_BLUE,
                  "body": curses.COLOR_BLACK, "accent": curses.COLOR_RED},
    "hacker":   {"bg": curses.COLOR_BLACK,  "title": curses.COLOR_GREEN,
                  "body": curses.COLOR_GREEN, "accent": curses.COLOR_WHITE},
}

TRANSITION_CHARS = ["░", "▒", "▓", "█"]

class Slide:
    def __init__(self, title: str = "Slide Title", body: List[str] = None,
                 layout: str = "title_body", theme: str = "neon",
                 notes: str = "", image_ascii: str = ""):
        self.title      = title
        self.body       = body or ["• Point 1", "• Point 2", "• Point 3"]
        self.layout     = layout  # title_only / title_body / two_column / blank
        self.theme      = theme
        self.notes      = notes
        self.image_ascii = image_ascii

    def to_dict(self) -> Dict:
        return {"title": self.title, "body": self.body,
                "layout": self.layout, "theme": self.theme,
                "notes": self.notes}

    @staticmethod
    def from_dict(d: Dict) -> "Slide":
        return Slide(d.get("title",""), d.get("body",[]),
                     d.get("layout","title_body"), d.get("theme","neon"),
                     d.get("notes",""))


class Presentation:
    def __init__(self):
        self.slides: List[Slide] = []
        self.title  = "New Presentation"
        self.author = ""
        self.filename: Optional[str] = None
        self.modified = False

    def add_slide(self, after: int = -1) -> Slide:
        s = Slide(f"Slide {len(self.slides)+1}")
        if after < 0 or after >= len(self.slides):
            self.slides.append(s)
        else:
            self.slides.insert(after + 1, s)
        self.modified = True
        return s

    def remove_slide(self, idx: int):
        if 0 <= idx < len(self.slides) and len(self.slides) > 1:
            self.slides.pop(idx)
            self.modified = True

    def save(self, path: str) -> bool:
        data = {"title": self.title, "author": self.author,
                "slides": [s.to_dict() for s in self.slides]}
        try:
            with open(path, "w") as f:
                json.dump(data, f, indent=2)
            self.filename = path
            self.modified = False
            return True
        except:
            return False

    def load(self, path: str) -> bool:
        try:
            with open(path) as f:
                data = json.load(f)
            self.title  = data.get("title", "")
            self.author = data.get("author", "")
            self.slides = [Slide.from_dict(s) for s in data.get("slides", [])]
            self.filename = path
            self.modified = False
            return True
        except:
            return False

    def export_html(self, path: str) -> bool:
        html_path = os.path.splitext(path)[0] + ".html"
        slides_html = ""
        for i, slide in enumerate(self.slides):
            body_html = "".join(f"<li>{line.lstrip('•- ')}</li>" for line in slide.body if line.strip())
            slides_html += f"""
<div class="slide" id="slide-{i+1}">
  <div class="slide-num">Slide {i+1} / {len(self.slides)}</div>
  <h1 class="slide-title">{slide.title}</h1>
  <ul class="slide-body">{body_html}</ul>
  {"<div class='notes'><b>Notes:</b> " + slide.notes + "</div>" if slide.notes else ""}
</div>"""
        html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<title>{self.title}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ background: #111; color: #eee; font-family: 'Segoe UI', sans-serif; margin: 0; }}
  .slide {{ min-height: 100vh; display: flex; flex-direction: column;
             justify-content: center; padding: 60px 80px;
             border-bottom: 3px solid #00ffff; page-break-after: always; }}
  .slide:nth-child(even) {{ background: #1a1a2e; }}
  .slide-num {{ color: #666; font-size: 0.8em; position: absolute; top: 20px; right: 30px; }}
  .slide-title {{ font-size: 3em; color: #00ffff; margin: 0 0 30px; border-left: 5px solid #ff00ff; padding-left: 20px; }}
  .slide-body  {{ font-size: 1.4em; line-height: 2; color: #eee; list-style: none; padding: 0; }}
  .slide-body li::before {{ content: "▶ "; color: #00ffff; }}
  .notes {{ margin-top: 30px; color: #888; font-style: italic; border-top: 1px solid #333; padding-top: 10px; font-size: 0.9em; }}
  @media print {{ .slide {{ min-height: 100vh; }} }}
</style>
</head><body>
<div style="position:fixed;top:10px;left:50%;transform:translateX(-50%);background:#222;padding:8px 20px;border-radius:20px;color:#0cf;font-size:0.9em;z-index:99">
  {self.title} — {self.author} — {len(self.slides)} slides
</div>
{slides_html}
</body></html>"""
        try:
            with open(html_path, "w") as f:
                f.write(html)
            return True
        except:
            return False

    def export_text(self, path: str) -> bool:
        txt_path = os.path.splitext(path)[0] + ".txt"
        try:
            with open(txt_path, "w") as f:
                f.write(f"{self.title}\n")
                f.write(f"Author: {self.author}\n")
                f.write(f"{'='*60}\n\n")
                for i, slide in enumerate(self.slides):
                    f.write(f"SLIDE {i+1}: {slide.title}\n")
                    f.write(f"{'─'*40}\n")
                    for line in slide.body:
                        f.write(f"  {line}\n")
                    if slide.notes:
                        f.write(f"\n  [Notes] {slide.notes}\n")
                    f.write("\n")
            return True
        except:
            return False


class NeonImpress:
    def __init__(self, filename: Optional[str] = None):
        self.pres      = Presentation()
        self.slide_idx = 0
        self.mode      = "EDITOR"   # EDITOR / PRESENT / EDIT_SLIDE / OUTLINE
        self.status    = ""
        self.status_t  = 0
        self.edit_field = 0         # 0=title, 1..N=body lines
        self.edit_buf  = ""
        self.show_notes = False

        if filename:
            self.pres.load(filename)
        else:
            # Default presentation
            s1 = Slide("Welcome to NeonImpress",
                        ["", "• Professional terminal presentations",
                         "• Keyboard-driven workflow",
                         "• Export to HTML & Text",
                         "• Multiple layouts & themes"],
                        theme="neon")
            self.pres.slides = [s1]
            self.pres.add_slide()
            self.pres.slides[-1].title = "New Slide"
            self.pres.slides[-1].body  = ["• Add your content here"]

    def set_status(self, msg: str):
        self.status = msg
        self.status_t = time.time()

    def cur_slide(self) -> Optional[Slide]:
        if self.pres.slides and 0 <= self.slide_idx < len(self.pres.slides):
            return self.pres.slides[self.slide_idx]
        return None

    # ── Draw slide content ────────────────────────────────────────
    def draw_slide(self, stdscr, slide: Slide, present_mode: bool = False):
        h, w = stdscr.getmaxyx()
        is_editing = (self.mode == "EDIT_SLIDE")

        # Background
        stdscr.bkgd(" ", curses.color_pair(1))

        # Top border
        border_line = "▓" * w
        try: stdscr.addstr(0, 0, border_line[:w], curses.color_pair(3))
        except: pass

        # Slide counter
        counter = f"  {self.slide_idx+1} / {len(self.pres.slides)}  "
        try: stdscr.addstr(0, w - len(counter) - 1, counter, curses.color_pair(3))
        except: pass

        # Title area
        title_y = h // 5
        title   = slide.title
        if is_editing and self.edit_field == 0:
            title = self.edit_buf + "█"
        title_x = max(4, (w - len(title)) // 2)
        try:
            stdscr.addstr(title_y - 1, 4, "┌" + "─" * (w - 10) + "┐", curses.color_pair(5))
            stdscr.addstr(title_y, 4, "│ " + title.center(w-12)[:w-12] + " │", curses.color_pair(3))
            stdscr.addstr(title_y + 1, 4, "└" + "─" * (w - 10) + "┘", curses.color_pair(5))
        except: pass

        # Body area
        body_start = title_y + 4
        for i, line in enumerate(slide.body):
            y = body_start + i * 2
            if y >= h - 4: break
            display_line = line
            if is_editing and self.edit_field == i + 1:
                display_line = self.edit_buf + "█"
            indent = "    " if not line.startswith("•") and not line.startswith("-") else "  "
            try:
                color = curses.color_pair(4) if line.startswith("•") or line.startswith("-") else curses.color_pair(1)
                stdscr.addstr(y, 4, f"{indent}{display_line[:w-8]}", color)
            except: pass

        # Notes
        if self.show_notes and slide.notes:
            try:
                stdscr.addstr(h-5, 2, "─ Notes " + "─"*(w-10), curses.color_pair(6))
                stdscr.addstr(h-4, 4, slide.notes[:w-6], curses.color_pair(6))
            except: pass

        # Bottom bar
        if not present_mode:
            help_txt = " [E]Edit  [N]New  [D]Delete  [P]Present  [S]Save  [H]HTML  [Q]Quit  [←→]Navigate  [?]Notes"
            stat = (self.status if (time.time() - self.status_t < 4) else help_txt)
            try: stdscr.addstr(h-2, 0, stat[:w].ljust(w-1)[:w-1], curses.color_pair(2))
            except: pass
            try: stdscr.addstr(h-1, 0, f" Theme: {slide.theme}  Layout: {slide.layout}  "
                                f"{'[MODIFIED]' if self.pres.modified else ''}", curses.color_pair(7))
            except: pass
        else:
            # Present mode help
            try: stdscr.addstr(h-1, 0, " ←/→ Navigate  ESC Quit  N Notes  ?: Help", curses.color_pair(7))
            except: pass

    def draw_outline(self, stdscr):
        h, w = stdscr.getmaxyx()
        stdscr.clear()
        title = f" OUTLINE VIEW — {self.pres.title} ({len(self.pres.slides)} slides)"
        try: stdscr.addstr(0, 0, title.ljust(w)[:w], curses.color_pair(2))
        except: pass
        for i, slide in enumerate(self.pres.slides):
            y = i * 3 + 2
            if y >= h - 2: break
            is_cur = (i == self.slide_idx)
            marker = "▶" if is_cur else " "
            try:
                color = curses.color_pair(3) if is_cur else curses.color_pair(1)
                stdscr.addstr(y,   0, f" {marker} {i+1:2}. {slide.title[:w-10]}", color)
                stdscr.addstr(y+1, 0, f"       {slide.body[0][:w-8] if slide.body else ''}", curses.color_pair(6))
            except: pass
        try: stdscr.addstr(h-2, 0, " ESC:Editor  Enter:Go to slide  N:New slide", curses.color_pair(7))
        except: pass

    def handle_editor(self, key: int, stdscr) -> bool:
        slide = self.cur_slide()
        if not slide: return True

        if key == ord("q") or key == ord("Q"):
            return False
        elif key == curses.KEY_RIGHT or key == ord("l"):
            self.slide_idx = min(len(self.pres.slides)-1, self.slide_idx+1)
        elif key == curses.KEY_LEFT or key == ord("h"):
            self.slide_idx = max(0, self.slide_idx-1)
        elif key == ord("e") or key == ord("E"):
            self.mode = "EDIT_SLIDE"
            self.edit_field = 0
            self.edit_buf   = slide.title
        elif key == ord("n") or key == ord("N"):
            self.pres.add_slide(self.slide_idx)
            self.slide_idx += 1
            self.set_status("New slide added")
        elif key == ord("d") or key == ord("D"):
            self.pres.remove_slide(self.slide_idx)
            self.slide_idx = min(self.slide_idx, len(self.pres.slides)-1)
            self.set_status("Slide deleted")
        elif key == ord("p") or key == ord("P"):
            self.mode = "PRESENT"
        elif key == ord("o") or key == ord("O"):
            self.mode = "OUTLINE"
        elif key == ord("s") or key == ord("S"):
            path = self.pres.filename
            if not path:
                curses.echo()
                h2, w2 = stdscr.getmaxyx()
                stdscr.addstr(h2-1, 0, "Save as (.json): ")
                path = stdscr.getstr(h2-1, 17, 40).decode().strip()
                curses.noecho()
                if not path: return True
                if not path.endswith(".json"): path += ".json"
            self.pres.save(path)
            self.set_status(f"Saved: {path}")
        elif key == ord("H"):
            if self.pres.filename:
                self.pres.export_html(self.pres.filename)
                self.set_status("Exported HTML")
            else:
                self.set_status("Save first")
        elif key == ord("T"):
            if self.pres.filename:
                self.pres.export_text(self.pres.filename)
                self.set_status("Exported TXT")
        elif key == ord("?"):
            self.show_notes = not self.show_notes
        elif key == ord("t"):
            # Cycle theme
            themes = list(SLIDE_THEMES.keys())
            idx = themes.index(slide.theme) if slide.theme in themes else 0
            slide.theme = themes[(idx+1) % len(themes)]
            self.pres.modified = True
        return True

    def handle_edit_slide(self, key: int) -> bool:
        slide = self.cur_slide()
        if not slide: return True

        if key == 27:  # ESC — exit edit
            self.mode = "EDITOR"
        elif key in (10, 13):  # Enter — commit field, move to next
            if self.edit_field == 0:
                slide.title = self.edit_buf
                self.edit_field = 1
                self.edit_buf = slide.body[0] if slide.body else ""
            elif self.edit_field <= len(slide.body):
                slide.body[self.edit_field-1] = self.edit_buf
                self.edit_field += 1
                if self.edit_field > len(slide.body):
                    slide.body.append("")
                self.edit_buf = slide.body[self.edit_field-1] if self.edit_field-1 < len(slide.body) else ""
            self.pres.modified = True
        elif key in (curses.KEY_BACKSPACE, 127, 8):
            self.edit_buf = self.edit_buf[:-1]
        elif 32 <= key < 127:
            self.edit_buf += chr(key)
        return True

    def handle_present(self, key: int) -> bool:
        if key in (27, ord("q"), ord("Q")):
            self.mode = "EDITOR"
        elif key in (curses.KEY_RIGHT, ord(" "), 10, 13):
            self.slide_idx = min(len(self.pres.slides)-1, self.slide_idx+1)
        elif key in (curses.KEY_LEFT, curses.KEY_BACKSPACE):
            self.slide_idx = max(0, self.slide_idx-1)
        elif key == ord("?") or key == ord("n"):
            self.show_notes = not self.show_notes
        return True

    def handle_outline(self, key: int) -> bool:
        if key == 27:
            self.mode = "EDITOR"
        elif key == curses.KEY_UP:
            self.slide_idx = max(0, self.slide_idx-1)
        elif key == curses.KEY_DOWN:
            self.slide_idx = min(len(self.pres.slides)-1, self.slide_idx+1)
        elif key in (10, 13):
            self.mode = "EDITOR"
        elif key == ord("n"):
            self.pres.add_slide(self.slide_idx)
            self.slide_idx += 1
        return True

    def run(self, stdscr):
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE,   curses.COLOR_BLACK)
        curses.init_pair(2, curses.COLOR_BLACK,   curses.COLOR_CYAN)
        curses.init_pair(3, curses.COLOR_CYAN,    curses.COLOR_BLACK)
        curses.init_pair(4, curses.COLOR_YELLOW,  curses.COLOR_BLACK)
        curses.init_pair(5, curses.COLOR_MAGENTA, curses.COLOR_BLACK)
        curses.init_pair(6, curses.COLOR_GREEN,   curses.COLOR_BLACK)
        curses.init_pair(7, curses.COLOR_WHITE,   curses.COLOR_BLACK)
        curses.curs_set(0)
        stdscr.keypad(True)

        while True:
            stdscr.clear()
            slide = self.cur_slide()
            if self.mode == "EDITOR" and slide:
                self.draw_slide(stdscr, slide)
            elif self.mode == "PRESENT" and slide:
                self.draw_slide(stdscr, slide, present_mode=True)
            elif self.mode == "EDIT_SLIDE" and slide:
                self.draw_slide(stdscr, slide)
            elif self.mode == "OUTLINE":
                self.draw_outline(stdscr)
            stdscr.refresh()

            key = stdscr.getch()
            running = True
            if self.mode == "EDITOR":
                running = self.handle_editor(key, stdscr)
            elif self.mode == "PRESENT":
                running = self.handle_present(key)
            elif self.mode == "EDIT_SLIDE":
                running = self.handle_edit_slide(key)
            elif self.mode == "OUTLINE":
                running = self.handle_outline(key)
            if not running:
                break


def main():
    parser = argparse.ArgumentParser(description="NeonOS NeonImpress — Presentation Tool")
    parser.add_argument("file", nargs="?", help=".json presentation file")
    parser.add_argument("--export-html", action="store_true")
    args = parser.parse_args()

    app = NeonImpress(args.file)

    if args.export_html and args.file:
        if app.pres.export_html(args.file):
            print(f"Exported: {os.path.splitext(args.file)[0]}.html")
        sys.exit(0)

    try:
        curses.wrapper(app.run)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
