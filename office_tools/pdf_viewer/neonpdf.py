#!/usr/bin/env python3
"""NeonPDF - Terminal PDF Viewer v1.0"""
import curses,os,sys,re,subprocess,argparse

def extract_text(path):
    try:
        r=subprocess.run(["pdftotext","-layout",path,"-"],capture_output=True,text=True,timeout=30)
        if r.returncode==0: return r.stdout.split("\x0c")
    except: pass
    try:
        from pypdf import PdfReader
        rd=PdfReader(path); return [p.extract_text() or "" for p in rd.pages]
    except: pass
    try:
        with open(path,"rb") as f: data=f.read()
        import re as re2
        blocks=re2.findall(rb'\(([^)]{1,200})\)',data)
        text=" ".join(b.decode(errors="replace") for b in blocks if len(b)>3)
        return [text]
    except Exception as e: return [f"Error: {e}"]

class PDFViewer:
    def __init__(self,path):
        self.path=path; self.pages=[]; self.cur=0; self.scroll=0; self.term=""
        print("Loading...",end="",flush=True)
        self.pages=extract_text(path) or ["(empty)"]
        print(f"\r{len(self.pages)} pages loaded   ")
    def run(self,stdscr):
        curses.start_color(); curses.use_default_colors()
        curses.init_pair(1,curses.COLOR_CYAN,-1); curses.init_pair(2,curses.COLOR_WHITE,curses.COLOR_BLUE)
        curses.init_pair(3,curses.COLOR_BLACK,curses.COLOR_YELLOW); curses.curs_set(0)
        searching=False; sbuf=""
        while True:
            h,w=stdscr.getmaxyx(); stdscr.clear()
            lines=(self.pages[self.cur] if self.cur<len(self.pages) else "").splitlines()
            try:
                hdr=f" NeonPDF | {os.path.basename(self.path)} | Pg {self.cur+1}/{len(self.pages)} | /=search q=quit "
                stdscr.addstr(0,0,hdr[:w-1].ljust(w-1),curses.color_pair(2))
                vis=h-3; self.scroll=max(0,min(self.scroll,max(0,len(lines)-vis)))
                for i,ln in enumerate(lines[self.scroll:self.scroll+vis]):
                    attr=curses.color_pair(3)|curses.A_BOLD if self.term and self.term.lower() in ln.lower() else 0
                    try: stdscr.addstr(1+i,0,ln[:w-1],attr)
                    except: pass
                sb=f" Search: {sbuf}_ " if searching else f" ↑↓=scroll ←→=page /=search G=end g=top q=quit | pg {self.cur+1}/{len(self.pages)} "
                stdscr.addstr(h-1,0,sb[:w-1].ljust(w-1),curses.color_pair(2) if not searching else curses.color_pair(1))
            except: pass
            stdscr.refresh(); k=stdscr.getch()
            if searching:
                if k==27: searching=False; sbuf=""
                elif k in(10,13): self.term=sbuf; searching=False; self.scroll=next((i for i,l in enumerate(lines) if sbuf.lower() in l.lower()),0)
                elif k in(127,curses.KEY_BACKSPACE): sbuf=sbuf[:-1]
                elif 32<=k<127: sbuf+=chr(k)
            else:
                if k in(ord("q"),ord("Q"),27): break
                elif k==curses.KEY_DOWN: self.scroll+=1
                elif k==curses.KEY_UP: self.scroll=max(0,self.scroll-1)
                elif k in(curses.KEY_RIGHT,curses.KEY_NPAGE,ord(" ")): self.cur=min(len(self.pages)-1,self.cur+1); self.scroll=0
                elif k in(curses.KEY_LEFT,curses.KEY_PPAGE): self.cur=max(0,self.cur-1); self.scroll=0
                elif k==ord("/"): searching=True; sbuf=""
                elif k==ord("G"): self.cur=len(self.pages)-1; self.scroll=0
                elif k==ord("g"): self.cur=0; self.scroll=0
ap=argparse.ArgumentParser(); ap.add_argument("file"); args=ap.parse_args()
v=PDFViewer(args.file); curses.wrapper(v.run)
