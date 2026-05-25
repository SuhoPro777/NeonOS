#!/usr/bin/env python3
"""NeonPresent - Terminal Presentation Tool v1.0
Create and display slide presentations in the terminal with animations"""
import curses,json,os,sys,time,re,argparse
C="\033[38;2;0;255;255m";G="\033[38;2;57;255;20m";B="\033[1m";E="\033[0m"
THEMES={"phantom":{"title":"\033[38;2;0;255;255m","body":"\033[38;2;220;220;240m","bg":"\033[48;2;5;5;15m","accent":"\033[38;2;255;0;128m"},
        "matrix":{"title":"\033[38;2;0;255;0m","body":"\033[38;2;0;200;0m","bg":"\033[48;2;0;0;0m","accent":"\033[38;2;0;255;0m"},
        "ocean":{"title":"\033[38;2;0;191;255m","body":"\033[38;2;173;216;230m","bg":"\033[48;2;0;20;40m","accent":"\033[38;2;32;178;170m"}}
DEMO_SLIDES=[
    {"title":"NeonOS: The Future OS","body":["• Built from scratch in C","• Advanced kernel with custom syscalls","• Kali-grade security tools","• Phantom Edge terminal shell"],"type":"title"},
    {"title":"Architecture Overview","body":["KERNEL","  ├─ Memory Manager (paging, heap)","  ├─ Process Scheduler","  ├─ IPC (pipes, shmem, signals)","  └─ Driver Model (disk, kbd, net)"],"type":"code"},
    {"title":"Security Tools","body":["20 professional tools:","  🔴 NeonXploit — Exploit Framework","  🟡 NeonSniffer — Packet Analyzer","  🟢 NeonVulnScan — Vuln Scanner","  🔵 NeonC2 — C2 Framework","  + 16 more..."],"type":"list"},
    {"title":"Terminal: NSH v3.0","body":["  Powerline prompt with git, timer","  Live syntax highlighting","  Fuzzy Ctrl+R history search","  Smart tab completion","  Vi/Emacs modes","  6 color themes"],"type":"list"},
    {"title":"Thank You","body":["NeonOS — Stay Phantom","","  github.com/neonos","  neonos.dev"],"type":"end"},
]
class Presentation:
    def __init__(self,slides,theme="phantom"):
        self.slides=slides; self.cur=0; self.theme=THEMES.get(theme,THEMES["phantom"])
    def draw_box(self,stdscr,y,x,h,w,color):
        try:
            stdscr.addstr(y,x,"╔"+"═"*(w-2)+"╗",color)
            for i in range(1,h-1): stdscr.addstr(y+i,x,"║"+" "*(w-2)+"║",color)
            stdscr.addstr(y+h-1,x,"╚"+"═"*(w-2)+"╝",color)
        except: pass
    def draw_slide(self,stdscr):
        if self.cur>=len(self.slides): return
        slide=self.slides[self.cur]; h,w=stdscr.getmaxyx()
        t=self.theme; stdscr.clear()
        # Background suggestion (terminals can't really do bg colors easily)
        # Progress bar
        progress=(self.cur+1)/len(self.slides)
        bar_w=w-4; filled=int(bar_w*progress)
        try:
            stdscr.addstr(h-2,2,"["+"█"*filled+"░"*(bar_w-filled)+"]",curses.color_pair(1))
            stdscr.addstr(h-1,2,f" Slide {self.cur+1}/{len(self.slides)} | ← → navigate | Q quit ",curses.color_pair(2))
        except: pass
        # Title
        title=slide.get("title","")
        ty=h//6
        try:
            # Draw title with decoration
            deco="═"*((w-len(title)-4)//2)
            title_line=f" {deco} {title} {deco} "
            stdscr.addstr(ty,max(0,(w-len(title_line))//2),title_line[:w-1],curses.color_pair(1)|curses.A_BOLD)
            stdscr.addstr(ty+1,2,"─"*(w-4),curses.color_pair(3))
        except: pass
        # Body
        body=slide.get("body",[])
        by=ty+3
        for i,line in enumerate(body):
            if by+i>=h-3: break
            try:
                lx=max(2,(w-max(len(l) for l in body if l))//2) if slide.get("type")=="title" else 6
                attr=curses.color_pair(1)|curses.A_BOLD if line.startswith("•") or line.startswith("🔴") else curses.color_pair(3)
                stdscr.addstr(by+i,lx,line[:w-lx-1],attr)
            except: pass
    def run(self,stdscr):
        curses.start_color(); curses.use_default_colors()
        curses.init_pair(1,curses.COLOR_CYAN,-1)
        curses.init_pair(2,curses.COLOR_WHITE,curses.COLOR_BLUE)
        curses.init_pair(3,curses.COLOR_WHITE,-1)
        curses.init_pair(4,curses.COLOR_YELLOW,-1)
        curses.curs_set(0)
        while True:
            self.draw_slide(stdscr); stdscr.refresh()
            key=stdscr.getch()
            if key in(ord('q'),ord('Q'),27): break
            elif key in(curses.KEY_RIGHT,ord(' '),10):
                if self.cur<len(self.slides)-1: self.cur+=1
            elif key in(curses.KEY_LEFT,ord('b')):
                if self.cur>0: self.cur-=1
            elif key==curses.KEY_HOME: self.cur=0
            elif key==curses.KEY_END: self.cur=len(self.slides)-1
def load_pres(path):
    if path.endswith(".json"):
        with open(path) as f: return json.load(f)
    # Parse simple markdown-like format
    slides=[]; current=None
    with open(path) as f:
        for line in f:
            line=line.rstrip()
            if line.startswith("# "):
                if current: slides.append(current)
                current={"title":line[2:],"body":[]}
            elif current is not None and line:
                current["body"].append(line)
    if current: slides.append(current)
    return slides
ap=argparse.ArgumentParser()
ap.add_argument("file",nargs="?",help="Presentation file (.json or .md)")
ap.add_argument("--theme",default="phantom",choices=["phantom","matrix","ocean"])
args=ap.parse_args()
slides=DEMO_SLIDES if not args.file else (load_pres(args.file) if os.path.exists(args.file) else DEMO_SLIDES)
pres=Presentation(slides,args.theme)
curses.wrapper(pres.run)
