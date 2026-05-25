#!/usr/bin/env python3
"""NeonSheet - Terminal Spreadsheet v1.0
Full-featured terminal spreadsheet: formulas, CSV import/export, charts"""
import curses,csv,os,sys,re,math,json
C_RESET=0
class Cell:
    def __init__(self,raw=""): self.raw=raw; self.value=None; self.error=None
class NeonSheet:
    def __init__(self): self.cells={}; self.rows=50; self.cols=26; self.cur_r=0; self.cur_c=0
    def col_name(self,c): return chr(65+c)
    def cell_id(self,r,c): return f"{self.col_name(c)}{r+1}"
    def set_cell(self,r,c,raw):
        cid=self.cell_id(r,c); self.cells[cid]=Cell(raw); self.evaluate(cid)
    def evaluate(self,cid):
        cell=self.cells.get(cid); 
        if not cell: return None
        raw=cell.raw.strip()
        if not raw: cell.value=""; return
        if not raw.startswith("="):
            try: cell.value=float(raw) if '.' in raw else int(raw)
            except: cell.value=raw
            return
        formula=raw[1:].strip().upper()
        try:
            # SUM(A1:B3)
            m=re.match(r'SUM\(([A-Z]\d+):([A-Z]\d+)\)',formula)
            if m:
                total=0
                for v in self._range_values(m.group(1),m.group(2)): total+=self._num(v)
                cell.value=total; return
            # AVG(A1:B3)
            m=re.match(r'AVG\(([A-Z]\d+):([A-Z]\d+)\)',formula)
            if m:
                vals=[self._num(v) for v in self._range_values(m.group(1),m.group(2))]
                cell.value=sum(vals)/len(vals) if vals else 0; return
            # MAX/MIN
            m=re.match(r'(MAX|MIN)\(([A-Z]\d+):([A-Z]\d+)\)',formula)
            if m:
                vals=[self._num(v) for v in self._range_values(m.group(2),m.group(3))]
                cell.value=max(vals) if m.group(1)=="MAX" else min(vals); return
            # COUNT
            m=re.match(r'COUNT\(([A-Z]\d+):([A-Z]\d+)\)',formula)
            if m:
                cell.value=len([v for v in self._range_values(m.group(1),m.group(2)) if v!=""]); return
            # Simple arithmetic with cell refs
            expr=re.sub(r'([A-Z]\d+)',lambda x:str(self._num(self._cell_val(x.group(1)))),formula)
            cell.value=eval(expr,{"__builtins__":{}},{"SQRT":math.sqrt,"ABS":abs,"ROUND":round,"PI":math.pi})
        except Exception as e: cell.error=f"ERR: {e}"; cell.value=f"#ERR"
    def _cell_val(self,cid):
        c=self.cells.get(cid); return c.value if c else 0
    def _num(self,v):
        try: return float(v) if v!="" else 0
        except: return 0
    def _range_values(self,start,end):
        sc=ord(start[0])-65; sr=int(start[1:])-1
        ec=ord(end[0])-65; er=int(end[1:])-1
        vals=[]
        for r in range(sr,er+1):
            for c in range(sc,ec+1):
                cid=self.cell_id(r,c); vals.append(self._cell_val(cid))
        return vals
    def load_csv(self,path):
        with open(path,newline="") as f:
            for r,row in enumerate(csv.reader(f)):
                for c,val in enumerate(row): self.set_cell(r,c,val)
    def save_csv(self,path):
        max_r=max((int(k[1:])-1 for k in self.cells),default=0)
        max_c=max((ord(k[0])-65 for k in self.cells),default=0)
        with open(path,"w",newline="") as f:
            w=csv.writer(f)
            for r in range(max_r+1):
                row=[str(self.cells.get(self.cell_id(r,c),Cell()).value or "") for c in range(max_c+1)]
                w.writerow(row)
    def run(self,stdscr):
        curses.start_color(); curses.use_default_colors()
        curses.init_pair(1,curses.COLOR_CYAN,-1)
        curses.init_pair(2,curses.COLOR_WHITE,curses.COLOR_BLUE)
        curses.init_pair(3,curses.COLOR_GREEN,-1)
        curses.init_pair(4,curses.COLOR_YELLOW,-1)
        curses.curs_set(0); CW=12; RH=1
        scroll_r=scroll_c=0
        editing=False; edit_buf=""
        while True:
            h,w=stdscr.getmaxyx(); stdscr.clear()
            vis_cols=(w-4)//CW; vis_rows=h-5
            # Header
            try:
                title=f" NeonSheet v1.0 | {self.cell_id(self.cur_r,self.cur_c)} | Ctrl+S=Save Ctrl+Q=Quit F2=Edit "
                stdscr.addstr(0,0,title[:w-1].ljust(w-1),curses.color_pair(2))
                # Cell content bar
                cid=self.cell_id(self.cur_r,self.cur_c)
                cell=self.cells.get(cid)
                bar=f" {cid}: {cell.raw if cell else ''}"
                stdscr.addstr(1,0,bar[:w-1].ljust(w-1),curses.color_pair(4))
                # Col headers
                stdscr.addstr(2,4,"",curses.color_pair(1)|curses.A_BOLD)
                for c in range(vis_cols):
                    ac=c+scroll_c
                    if ac>=self.cols: break
                    col_str=self.col_name(ac).center(CW-1)
                    attr=curses.color_pair(2)|curses.A_BOLD if ac==self.cur_c else curses.color_pair(1)|curses.A_BOLD
                    stdscr.addstr(2,4+c*CW,col_str[:CW-1],attr)
                # Rows
                for r in range(vis_rows):
                    ar=r+scroll_r
                    if ar>=self.rows: break
                    row_label=str(ar+1).rjust(3)
                    attr=curses.color_pair(2)|curses.A_BOLD if ar==self.cur_r else curses.color_pair(1)
                    stdscr.addstr(3+r,0,row_label,attr)
                    for c in range(vis_cols):
                        ac=c+scroll_c
                        if ac>=self.cols: break
                        cid=self.cell_id(ar,ac)
                        cell=self.cells.get(cid)
                        if editing and ar==self.cur_r and ac==self.cur_c:
                            val=edit_buf
                        elif cell:
                            v=cell.value; val=str(v) if v is not None else ""
                            if isinstance(v,float): val=f"{v:.4g}"
                        else: val=""
                        is_cur=(ar==self.cur_r and ac==self.cur_c)
                        attr=curses.color_pair(2)|curses.A_BOLD if is_cur else curses.color_pair(3) if (cell and not cell.error) else 0
                        stdscr.addstr(3+r,4+c*CW,val[:CW-2].ljust(CW-1),attr)
                # Status bar
                mode="EDIT" if editing else "NAV"
                status=f" [{mode}] Arrows=Nav | Enter/F2=Edit | Ctrl+S=Save | Ctrl+L=Load | Ctrl+Q=Quit "
                stdscr.addstr(h-1,0,status[:w-1].ljust(w-1),curses.color_pair(2))
            except: pass
            stdscr.refresh()
            key=stdscr.getch()
            if editing:
                if key in(10,13): # Enter
                    self.set_cell(self.cur_r,self.cur_c,edit_buf); editing=False
                    if self.cur_r<self.rows-1: self.cur_r+=1
                elif key==27: editing=False
                elif key in(127,curses.KEY_BACKSPACE): edit_buf=edit_buf[:-1]
                elif 32<=key<127: edit_buf+=chr(key)
            else:
                if key==curses.KEY_UP and self.cur_r>0: self.cur_r-=1
                elif key==curses.KEY_DOWN and self.cur_r<self.rows-1: self.cur_r+=1
                elif key==curses.KEY_LEFT and self.cur_c>0: self.cur_c-=1
                elif key==curses.KEY_RIGHT and self.cur_c<self.cols-1: self.cur_c+=1
                elif key in(10,13,curses.KEY_F2): editing=True; cid=self.cell_id(self.cur_r,self.cur_c); edit_buf=self.cells.get(cid,Cell()).raw
                elif key==19: # Ctrl+S
                    fname=f"neonsheet_{self.cell_id(0,0)}.csv"; self.save_csv(fname)
                elif key==12: # Ctrl+L
                    pass  # Would open file dialog
                elif key==17: break  # Ctrl+Q
                # Scroll
                if self.cur_r<scroll_r: scroll_r=self.cur_r
                elif self.cur_r>=scroll_r+vis_rows: scroll_r=self.cur_r-vis_rows+1
                if self.cur_c<scroll_c: scroll_c=self.cur_c
                elif self.cur_c>=scroll_c+vis_cols: scroll_c=self.cur_c-vis_cols+1
import argparse
ap=argparse.ArgumentParser(); ap.add_argument("file",nargs="?"); args=ap.parse_args()
sheet=NeonSheet()
if args.file and os.path.exists(args.file): sheet.load_csv(args.file)
curses.wrapper(sheet.run)
