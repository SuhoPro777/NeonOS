#!/usr/bin/env python3
"""NeonCal - Terminal Calendar & Event Manager v1.0"""
import curses,json,os,datetime,argparse
DATA=os.path.expanduser("~/.neonos/calendar.json")
os.makedirs(os.path.dirname(DATA),exist_ok=True)
MONTHS=["","January","February","March","April","May","June","July","August","September","October","November","December"]
WD=["Mo","Tu","We","Th","Fr","Sa","Su"]

class DB:
    def __init__(self):
        self.ev={}; self.td=[]
        try:
            with open(DATA) as f: d=json.load(f); self.ev=d.get("ev",{}); self.td=d.get("td",[])
        except: pass
    def save(self):
        with open(DATA,"w") as f: json.dump({"ev":self.ev,"td":self.td},f,indent=2)
    def add(self,ds,title,t=""):
        if ds not in self.ev: self.ev[ds]=[]
        self.ev[ds].append({"title":title,"time":t}); self.save()
    def delete(self,ds,i):
        if ds in self.ev and i<len(self.ev[ds]):
            self.ev[ds].pop(i)
            if not self.ev[ds]: del self.ev[ds]
            self.save()
    def get(self,ds): return self.ev.get(ds,[])
    def add_todo(self,t): self.td.append({"title":t,"done":False}); self.save()
    def toggle(self,i):
        if 0<=i<len(self.td): self.td[i]["done"]=not self.td[i]["done"]; self.save()

def days_in(y,m):
    import calendar; return calendar.monthrange(y,m)[1]

class Cal:
    def __init__(self):
        self.db=DB(); t=datetime.date.today()
        self.y=t.year; self.m=t.month; self.d=t.day; self.today=t; self.mode="cal"; self.todo_sel=0
    def run(self,stdscr):
        curses.start_color(); curses.use_default_colors()
        curses.init_pair(1,curses.COLOR_CYAN,-1); curses.init_pair(2,curses.COLOR_WHITE,curses.COLOR_BLUE)
        curses.init_pair(3,curses.COLOR_YELLOW,-1); curses.init_pair(4,curses.COLOR_GREEN,-1)
        curses.init_pair(5,curses.COLOR_RED,-1); curses.init_pair(6,curses.COLOR_BLACK,curses.COLOR_CYAN)
        curses.curs_set(0)
        while True:
            h,w=stdscr.getmaxyx(); stdscr.clear()
            try:
                hdr=f" NeonCal | {MONTHS[self.m]} {self.y} | A=add D=del Tab=todos Q=quit "
                stdscr.addstr(0,0,hdr[:w-1].ljust(w-1),curses.color_pair(2))
                cx=2; cy=2
                stdscr.addstr(cy,cx,f"  ◄ {MONTHS[self.m][:3]} {self.y} ►",curses.color_pair(1)|curses.A_BOLD); cy+=1
                for i,d in enumerate(WD):
                    stdscr.addstr(cy,cx+i*4,d,curses.color_pair(5) if i>=5 else curses.color_pair(1)|curses.A_BOLD)
                cy+=1
                fw=datetime.date(self.y,self.m,1).weekday(); dim=days_in(self.y,self.m); col=fw; row=cy
                for day in range(1,dim+1):
                    ds=f"{self.y:04d}-{self.m:02d}-{day:02d}"
                    ev=self.db.get(ds); it=(day==self.today.day and self.m==self.today.month and self.y==self.today.year); isel=(day==self.d)
                    if isel and it: attr=curses.color_pair(6)|curses.A_BOLD
                    elif it: attr=curses.color_pair(3)|curses.A_BOLD
                    elif isel: attr=curses.color_pair(2)|curses.A_BOLD
                    elif ev: attr=curses.color_pair(4)|curses.A_BOLD
                    elif col>=5: attr=curses.color_pair(5)
                    else: attr=0
                    stdscr.addstr(row,cx+col*4,f"{day:2d}{"*" if ev else " "}",attr)
                    col=(col+1)%7
                    if col==0: row+=1
                ex=35; ey=2; ds2=f"{self.y:04d}-{self.m:02d}-{self.d:02d}"
                evs=self.db.get(ds2)
                stdscr.addstr(ey,ex,f"── {ds2} ─────────────────",curses.color_pair(1)); ey+=1
                if evs:
                    for i,e in enumerate(evs[:10]):
                        stdscr.addstr(ey+i,ex,f"  {i+1}. {e.get("time","     ")} {e["title"][:30]}",curses.color_pair(4))
                else: stdscr.addstr(ey,ex,"  (no events)",curses.color_pair(3))
                if self.mode=="todo":
                    stdscr.addstr(1,0," TODO MODE | A=add T=toggle Tab/Esc=back ".ljust(w-1)[:w-1],curses.color_pair(1))
                    for i,t in enumerate(self.db.td[:h-4]):
                        s="✓" if t["done"] else "○"; col=curses.color_pair(3) if t["done"] else curses.color_pair(4)
                        stdscr.addstr(3+i,0,f"  {s} {t["title"][:50]}",col)
                stdscr.addstr(h-1,0," ←→↑↓=nav A=add D=del Tab=todos Q=quit ".ljust(w-1)[:w-1],curses.color_pair(2))
            except: pass
            stdscr.refresh(); k=stdscr.getch()
            if self.mode=="todo":
                if k in(9,27): self.mode="cal"
                elif k==ord("a"):
                    curses.echo(); curses.curs_set(1)
                    stdscr.addstr(h-1,0," New todo: ".ljust(w-1),curses.color_pair(3)); stdscr.refresh()
                    b=stdscr.getstr(h-1,11,50); curses.noecho(); curses.curs_set(0)
                    if b: self.db.add_todo(b.decode(errors="replace"))
                elif k==ord("t") and self.db.td: self.db.toggle(0)
                elif k in(ord("q"),ord("Q")): break
            else:
                dim=days_in(self.y,self.m)
                if k==curses.KEY_RIGHT:
                    if self.d<dim: self.d+=1
                    else: self.m=self.m%12+1; self.y=self.y+(1 if self.m==1 else 0); self.d=1
                elif k==curses.KEY_LEFT:
                    if self.d>1: self.d-=1
                    else: self.m=(self.m-2)%12+1; self.y=self.y-(1 if self.m==12 else 0); self.d=days_in(self.y,self.m)
                elif k==curses.KEY_DOWN: self.d=min(dim,self.d+7)
                elif k==curses.KEY_UP: self.d=max(1,self.d-7)
                elif k==9: self.mode="todo"
                elif k==ord("a"):
                    curses.echo(); curses.curs_set(1)
                    stdscr.addstr(h-1,0," Event title: ".ljust(w-1),curses.color_pair(3)); stdscr.refresh()
                    tb=stdscr.getstr(h-1,14,50)
                    stdscr.addstr(h-1,0," Time (HH:MM): ".ljust(w-1),curses.color_pair(3)); stdscr.refresh()
                    tmb=stdscr.getstr(h-1,15,8); curses.noecho(); curses.curs_set(0)
                    if tb:
                        ds3=f"{self.y:04d}-{self.m:02d}-{self.d:02d}"
                        self.db.add(ds3,tb.decode(errors="replace"),tmb.decode(errors="replace") if tmb else "")
                elif k==ord("d"):
                    ds4=f"{self.y:04d}-{self.m:02d}-{self.d:02d}"
                    if self.db.get(ds4): self.db.delete(ds4,0)
                elif k in(ord("q"),ord("Q"),27): break
                elif k==curses.KEY_HOME: t=datetime.date.today(); self.y=t.year; self.m=t.month; self.d=t.day
Cal_=Cal(); curses.wrapper(Cal_.run)
