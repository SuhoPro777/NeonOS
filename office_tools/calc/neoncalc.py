#!/usr/bin/env python3
"""
NeonOS NeonCalc - Terminal Spreadsheet (Excel-like)
Full spreadsheet with formulas, CSV import/export, cell formatting
"""

import curses
import os
import sys
import re
import csv
import json
import math
import argparse
from typing import Dict, List, Optional, Any, Tuple
from datetime import datetime

VERSION = "1.0.0"
MAX_COLS = 26
MAX_ROWS = 1000

def col_name(n: int) -> str:
    """0-based column index to letter (A, B, ... Z, AA, ...)"""
    result = ""
    n += 1
    while n > 0:
        n, r = divmod(n - 1, 26)
        result = chr(65 + r) + result
    return result

def col_index(s: str) -> int:
    """Letter column to 0-based index"""
    s = s.upper()
    result = 0
    for ch in s:
        result = result * 26 + (ord(ch) - 64)
    return result - 1

def cell_ref(ref: str) -> Optional[Tuple[int, int]]:
    """Parse cell reference like A1 → (row=0, col=0)"""
    m = re.match(r"([A-Z]+)(\d+)$", ref.strip().upper())
    if m:
        return int(m.group(2)) - 1, col_index(m.group(1))
    return None

class Cell:
    def __init__(self, raw: str = ""):
        self.raw    = raw      # What user typed
        self.value  = None     # Computed value
        self.fmt    = "auto"   # Format: auto / number / text / percent / date

    def is_formula(self) -> bool:
        return self.raw.startswith("=")

    def display(self, width: int = 10) -> str:
        v = self.value
        if v is None:
            return "".center(width)
        if isinstance(v, float):
            if v == int(v): s = str(int(v))
            else:           s = f"{v:.4g}"
        else:
            s = str(v)
        # Right-align numbers, left-align text
        if isinstance(v, (int, float)):
            return s.rjust(width)[:width]
        return s.ljust(width)[:width]


class Spreadsheet:
    def __init__(self):
        self.cells: Dict[Tuple[int,int], Cell] = {}
        self.col_widths: Dict[int, int] = {}
        self.filename: Optional[str] = None
        self.modified = False

    def get(self, row: int, col: int) -> Cell:
        return self.cells.get((row, col), Cell(""))

    def set(self, row: int, col: int, raw: str):
        if raw == "" and (row, col) in self.cells:
            del self.cells[(row, col)]
        else:
            self.cells[(row, col)] = Cell(raw)
        self.recalc()
        self.modified = True

    def get_value(self, row: int, col: int) -> Any:
        c = self.get(row, col)
        if c.value is not None: return c.value
        # Try to parse as number
        try:
            v = float(c.raw)
            return int(v) if v == int(v) else v
        except:
            return c.raw

    def recalc(self):
        """Evaluate all formula cells"""
        # Topological eval (simple: just eval in order, handle circular refs)
        for (r, c), cell in list(self.cells.items()):
            if cell.is_formula():
                cell.value = self._eval_formula(cell.raw[1:], r, c)
            else:
                try:
                    v = float(cell.raw)
                    cell.value = int(v) if v == int(v) else v
                except:
                    cell.value = cell.raw

    def _cell_val(self, ref: str) -> Any:
        pos = cell_ref(ref)
        if pos:
            return self.get_value(pos[0], pos[1])
        return 0

    def _range_vals(self, r1: str, r2: str) -> List[Any]:
        p1 = cell_ref(r1)
        p2 = cell_ref(r2)
        if not p1 or not p2: return []
        vals = []
        for r in range(min(p1[0],p2[0]), max(p1[0],p2[0])+1):
            for c in range(min(p1[1],p2[1]), max(p1[1],p2[1])+1):
                v = self.get_value(r, c)
                try: vals.append(float(v))
                except: pass
        return vals

    def _eval_formula(self, expr: str, cur_row: int, cur_col: int) -> Any:
        """Evaluate formula expression"""
        expr = expr.strip().upper()

        # Built-in functions
        fn_match = re.match(r"(\w+)\((.+)\)$", expr)
        if fn_match:
            fn_name = fn_match.group(1)
            args_str = fn_match.group(2)

            # Range functions
            range_m = re.match(r"([A-Z]+\d+):([A-Z]+\d+)$", args_str)
            if range_m:
                vals = self._range_vals(range_m.group(1), range_m.group(2))
                if not vals: return 0
                fn_map = {
                    "SUM":     lambda v: sum(v),
                    "AVG":     lambda v: sum(v)/len(v),
                    "AVERAGE": lambda v: sum(v)/len(v),
                    "MAX":     lambda v: max(v),
                    "MIN":     lambda v: min(v),
                    "COUNT":   lambda v: len(v),
                    "STDEV":   lambda v: math.sqrt(sum((x-sum(v)/len(v))**2 for x in v)/len(v)),
                    "PRODUCT": lambda v: math.prod(v),
                }
                fn = fn_map.get(fn_name)
                if fn:
                    try: return fn(vals)
                    except: return "#ERR"

            # Single-arg functions
            try:
                arg_val = self._eval_formula(args_str, cur_row, cur_col)
                v = float(arg_val)
                single_map = {
                    "SQRT": math.sqrt, "ABS": abs, "ROUND": round,
                    "FLOOR": math.floor, "CEIL": math.ceil,
                    "LOG": math.log10, "LN": math.log,
                    "SIN": math.sin, "COS": math.cos, "TAN": math.tan,
                    "EXP": math.exp,
                }
                fn = single_map.get(fn_name)
                if fn: return fn(v)
            except: pass

            # String functions
            if fn_name == "LEN":
                return len(str(self._eval_formula(args_str, cur_row, cur_col)))
            if fn_name == "NOW":
                return datetime.now().strftime("%Y-%m-%d %H:%M")
            if fn_name == "TODAY":
                return datetime.now().strftime("%Y-%m-%d")
            if fn_name == "PI":
                return math.pi

        # Replace cell references
        def replace_ref(m):
            ref = m.group(0)
            val = self._cell_val(ref)
            try: return str(float(val))
            except: return f'"{val}"'

        expr2 = re.sub(r"[A-Z]+\d+", replace_ref, expr)

        # Evaluate arithmetic
        try:
            result = eval(expr2, {"__builtins__": {}}, {
                "pi": math.pi, "e": math.e,
                "True": True, "False": False,
            })
            if isinstance(result, float) and result == int(result):
                return int(result)
            return result
        except Exception as e:
            return f"#ERR:{str(e)[:10]}"

    # ── File I/O ──────────────────────────────────────────────────
    def load_csv(self, path: str):
        self.cells.clear()
        try:
            with open(path, newline="", errors="replace") as f:
                reader = csv.reader(f)
                for r, row in enumerate(reader):
                    for c, val in enumerate(row):
                        if val.strip():
                            self.set(r, c, val)
            self.filename = path
            self.modified = False
            return True
        except Exception:
            return False

    def save_csv(self, path: str) -> bool:
        if not self.cells: return True
        max_r = max(r for r, c in self.cells) + 1
        max_c = max(c for r, c in self.cells) + 1
        try:
            with open(path, "w", newline="") as f:
                writer = csv.writer(f)
                for r in range(max_r):
                    row = []
                    for c in range(max_c):
                        cell = self.get(r, c)
                        v = cell.value if cell.value is not None else cell.raw
                        row.append(str(v) if v is not None else "")
                    writer.writerow(row)
            self.filename = path
            self.modified = False
            return True
        except Exception:
            return False

    def save_json(self, path: str) -> bool:
        data = {}
        for (r, c), cell in self.cells.items():
            data[f"{col_name(c)}{r+1}"] = {"raw": cell.raw, "value": str(cell.value)}
        try:
            with open(path, "w") as f:
                json.dump(data, f, indent=2)
            return True
        except:
            return False

    def export_html(self, path: str) -> bool:
        if not self.cells: return False
        max_r = max(r for r, c in self.cells) + 1
        max_c = max(c for r, c in self.cells) + 1
        html_path = os.path.splitext(path)[0] + ".html"
        try:
            rows_html = ""
            # Header row
            header = "<tr><th></th>" + "".join(f"<th>{col_name(c)}</th>" for c in range(max_c)) + "</tr>"
            for r in range(max_r):
                cells_html = f"<td><b>{r+1}</b></td>"
                for c in range(max_c):
                    cell = self.get(r, c)
                    v = cell.value if cell.value is not None else cell.raw
                    is_num = isinstance(v, (int, float))
                    align = "right" if is_num else "left"
                    cells_html += f'<td style="text-align:{align}">{v if v else ""}</td>'
                rows_html += f"<tr>{cells_html}</tr>"
            html = f"""<!DOCTYPE html><html><head><meta charset="UTF-8">
<title>{os.path.basename(path)}</title>
<style>
  body {{ font-family: monospace; }}
  table {{ border-collapse: collapse; width: 100%; }}
  th,td {{ border: 1px solid #ccc; padding: 4px 8px; }}
  th {{ background: #e0e0e0; }}
  tr:nth-child(even) {{ background: #f9f9f9; }}
</style></head><body>
<h2>{os.path.basename(path)}</h2>
<table>{header}{rows_html}</table>
</body></html>"""
            with open(html_path, "w") as f:
                f.write(html)
            return True
        except:
            return False


# ── TUI ───────────────────────────────────────────────────────────
class NeonCalc:
    def __init__(self, filename: Optional[str] = None):
        self.sheet     = Spreadsheet()
        self.cur_row   = 0
        self.cur_col   = 0
        self.view_row  = 0
        self.view_col  = 0
        self.status    = ""
        self.editing   = False
        self.edit_buf  = ""
        self.col_w     = 10  # default column width

        if filename:
            if filename.endswith(".csv"):
                self.sheet.load_csv(filename)
            elif filename.endswith(".json"):
                pass  # could implement JSON load
            else:
                self.sheet.load_csv(filename)

    def cell_name(self) -> str:
        return f"{col_name(self.cur_col)}{self.cur_row+1}"

    def draw(self, stdscr):
        h, w = stdscr.getmaxyx()
        stdscr.clear()
        cw = self.col_w

        # Scroll
        visible_cols = max(1, (w - 5) // (cw + 1))
        visible_rows = h - 5
        if self.cur_col < self.view_col:
            self.view_col = self.cur_col
        if self.cur_col >= self.view_col + visible_cols:
            self.view_col = self.cur_col - visible_cols + 1
        if self.cur_row < self.view_row:
            self.view_row = self.cur_row
        if self.cur_row >= self.view_row + visible_rows:
            self.view_row = self.cur_row - visible_rows + 1

        # Formula bar
        cell = self.sheet.get(self.cur_row, self.cur_col)
        formula_content = self.edit_buf if self.editing else cell.raw
        fname = self.sheet.filename or "New Spreadsheet"
        mod = " ●" if self.sheet.modified else ""
        fb_left = f" NeonCalc  {self.cell_name()}: {formula_content}"
        fb_right = f" {os.path.basename(fname)}{mod} "
        fb = fb_left.ljust(w - len(fb_right))[:w-len(fb_right)] + fb_right
        try: stdscr.addstr(0, 0, fb[:w], curses.color_pair(2))
        except: pass

        # Column headers
        header = "     "
        for c in range(self.view_col, min(self.view_col + visible_cols + 1, MAX_COLS)):
            hdr = col_name(c).center(cw)
            is_cur = (c == self.cur_col)
            try:
                stdscr.addstr(1, len(header), hdr[:cw],
                               curses.color_pair(3) if is_cur else curses.color_pair(8))
            except: pass
            header += hdr + " "

        # Row separator
        try: stdscr.addstr(2, 0, "─" * min(w, len(header)), curses.color_pair(8))
        except: pass

        # Rows
        for screen_r, row in enumerate(range(self.view_row, self.view_row + visible_rows)):
            y = screen_r + 3
            if y >= h - 2: break
            row_label = f"{row+1:>4} "
            try: stdscr.addstr(y, 0, row_label, curses.color_pair(8))
            except: pass
            x = 5
            for col in range(self.view_col, self.view_col + visible_cols + 1):
                if x + cw >= w: break
                c = self.sheet.get(row, col)
                is_cur = (row == self.cur_row and col == self.cur_col)
                text = c.display(cw)
                pair = 9 if is_cur else (4 if isinstance(c.value, (int,float)) else 1)
                try: stdscr.addstr(y, x, text, curses.color_pair(pair))
                except: pass
                x += cw + 1

        # Status bar
        try:
            help_txt = " Enter:Edit  ESC:Cancel  ^S:Save  ^E:Export  ^Q:Quit  F2:Formula"
            stat = (self.status or help_txt)[:w]
            stdscr.addstr(h-2, 0, stat.ljust(w-1)[:w-1], curses.color_pair(7))
        except: pass

        # Edit mode indicator
        if self.editing:
            try: stdscr.addstr(h-1, 0, f" [EDITING {self.cell_name()}]: {self.edit_buf}_")
            except: pass

        stdscr.refresh()

    def handle_key(self, key: int, stdscr) -> bool:
        if self.editing:
            if key in (10, 13):  # Enter — commit
                self.sheet.set(self.cur_row, self.cur_col, self.edit_buf)
                self.status = f"Set {self.cell_name()} = {self.edit_buf}"
                self.editing = False
                self.cur_row = min(self.cur_row + 1, MAX_ROWS - 1)
            elif key == 27:  # ESC — cancel
                self.editing = False
                self.status  = "Edit cancelled"
            elif key in (curses.KEY_BACKSPACE, 127, 8):
                self.edit_buf = self.edit_buf[:-1]
            elif 32 <= key < 127:
                self.edit_buf += chr(key)
            return True

        # Navigation
        if   key == curses.KEY_UP:    self.cur_row = max(0, self.cur_row - 1)
        elif key == curses.KEY_DOWN:  self.cur_row = min(MAX_ROWS-1, self.cur_row + 1)
        elif key == curses.KEY_LEFT:  self.cur_col = max(0, self.cur_col - 1)
        elif key == curses.KEY_RIGHT: self.cur_col = min(MAX_COLS-1, self.cur_col + 1)
        elif key == curses.KEY_HOME:  self.cur_col = 0
        elif key == curses.KEY_END:
            # Go to last used column in this row
            used = [c for (r, c) in self.sheet.cells if r == self.cur_row]
            self.cur_col = max(used) if used else 0
        elif key == curses.KEY_PPAGE: self.cur_row = max(0, self.cur_row - 20)
        elif key == curses.KEY_NPAGE: self.cur_row = min(MAX_ROWS-1, self.cur_row + 20)

        # Edit on Enter or printable key
        elif key in (10, 13):
            self.editing  = True
            self.edit_buf = ""
        elif key == curses.KEY_DC:  # Delete — clear cell
            self.sheet.set(self.cur_row, self.cur_col, "")
            self.status = f"Cleared {self.cell_name()}"
        elif key == 269 or key == curses.KEY_F2:  # F2 — edit existing
            self.editing  = True
            self.edit_buf = self.sheet.get(self.cur_row, self.cur_col).raw

        # Ctrl commands
        elif key == 19:  # Ctrl+S
            path = self.sheet.filename
            if not path:
                curses.echo()
                h, w = stdscr.getmaxyx()
                stdscr.addstr(h-1, 0, "Save as (CSV): ")
                path = stdscr.getstr(h-1, 15, 40).decode().strip()
                curses.noecho()
                if not path: return True
            if not path.endswith(".csv"): path += ".csv"
            self.sheet.save_csv(path)
            self.status = f"Saved: {path}"
        elif key == 5:   # Ctrl+E export HTML
            if self.sheet.filename:
                if self.sheet.export_html(self.sheet.filename):
                    self.status = f"Exported HTML: {os.path.splitext(self.sheet.filename)[0]}.html"
            else:
                self.status = "Save first to export"
        elif key == 17:  # Ctrl+Q
            return False
        elif 32 <= key < 127:
            # Start editing with typed character
            self.editing  = True
            self.edit_buf = chr(key)

        return True

    def run(self, stdscr):
        curses.start_color()
        curses.use_default_colors()
        curses.init_pair(1, curses.COLOR_WHITE,   -1)
        curses.init_pair(2, curses.COLOR_BLACK,   curses.COLOR_BLUE)
        curses.init_pair(3, curses.COLOR_BLACK,   curses.COLOR_CYAN)
        curses.init_pair(4, curses.COLOR_CYAN,    -1)
        curses.init_pair(5, curses.COLOR_MAGENTA, -1)
        curses.init_pair(6, curses.COLOR_GREEN,   -1)
        curses.init_pair(7, curses.COLOR_BLACK,   curses.COLOR_WHITE)
        curses.init_pair(8, curses.COLOR_BLUE,    -1)
        curses.init_pair(9, curses.COLOR_BLACK,   curses.COLOR_CYAN)
        curses.curs_set(0)
        stdscr.keypad(True)

        while True:
            self.draw(stdscr)
            key = stdscr.getch()
            if not self.handle_key(key, stdscr):
                break


def main():
    parser = argparse.ArgumentParser(description="NeonOS NeonCalc — Spreadsheet")
    parser.add_argument("file", nargs="?", help="CSV file to open")
    args = parser.parse_args()

    calc = NeonCalc(args.file)
    try:
        curses.wrapper(calc.run)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
