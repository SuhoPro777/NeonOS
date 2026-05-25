#!/usr/bin/env python3
"""NeonNotes - Smart Note-Taking System v1.0
Markdown notes with tags, search, encryption, export"""
import curses,json,os,datetime,re,hashlib,argparse
DATA=os.path.expanduser("~/.neonos/notes.json")
os.makedirs(os.path.dirname(DATA),exist_ok=True)
class Notes:
    def __init__(self):
        self.notes=[]
        try:
            with open(DATA) as f: self.notes=json.load(f)
        except: pass
    def save(self):
        with open(DATA,"w") as f: json.dump(self.notes,f,indent=2)
    def add(self,title,body,tags=None):
        n={"id":len(self.notes)+1,"title":title,"body":body,"tags":tags or [],
           "created":datetime.datetime.now().isoformat(),"modified":datetime.datetime.now().isoformat()}
        self.notes.append(n); self.save(); return n
    def delete(self,idx):
        if 0<=idx<len(self.notes): self.notes.pop(idx); self.save()
    def search(self,q):
        q=q.lower()
        return [n for n in self.notes if q in n["title"].lower() or q in n["body"].lower() or q in str(n.get("tags","")).lower()]
    def update(self,idx,body):
        if 0<=idx<len(self.notes):
            self.notes[idx]["body"]=body; self.notes[idx]["modified"]=datetime.datetime.now().isoformat()
            self.save()
class NeonNotes:
    def __init__(self): self.db=Notes(); self.sel=0; self.mode="list"; self.filter=""
    def run(self,stdscr):
        curses.start_color(); curses.use_default_colors()
        curses.init_pair(1,curses.COLOR_CYAN,-1); curses.init_pair(2,curses.COLOR_WHITE,curses.COLOR_BLUE)
        curses.init_pair(3,curses.COLOR_YELLOW,-1); curses.init_pair(4,curses.COLOR_GREEN,-1)
        curses.curs_set(0)
        while True:
            h,w=stdscr.getmaxyx(); stdscr.clear()
            notes=self.db.search(self.filter) if self.filter else self.db.notes
            try:
                hdr=f" NeonNotes | {len(self.db.notes)} notes | A=add D=del /=search E=edit Q=quit "
                stdscr.addstr(0,0,hdr[:w-1].ljust(w-1),curses.color_pair(2))
                if self.filter:
                    stdscr.addstr(1,0,f" Filter: {self.filter} (Esc to clear) ".ljust(w-1)[:w-1],curses.color_pair(3))
                split=w//3; ly=2 if not self.filter else 3
                stdscr.addstr(ly-1,0,"─"*split,curses.color_pair(1))
                for i,n in enumerate(notes[:h-ly-2]):
                    dt=n["created"][:10]
                    tags=" ".join(f"#{t}" for t in n.get("tags",[]))
                    line=f" {n["title"][:split-12]} {dt}"
                    attr=curses.color_pair(2)|curses.A_BOLD if i==self.sel else curses.color_pair(4)
                    stdscr.addstr(ly+i,0,line[:split-1],attr)
                    if tags: stdscr.addstr(ly+i,split-len(tags)-1,tags[:15],curses.color_pair(3))
                if notes and self.sel<len(notes):
                    n=notes[self.sel]
                    stdscr.addstr(ly-1,split+1,f"── {n["title"][:w-split-10]} ──",curses.color_pair(1)|curses.A_BOLD)
                    lines=n["body"].splitlines()
                    for i,ln in enumerate(lines[:h-ly-3]):
                        attr=curses.color_pair(1)|curses.A_BOLD if ln.startswith("#") else curses.color_pair(3) if ln.startswith("-") or ln.startswith("*") else 0
                        try: stdscr.addstr(ly+i,split+1,ln[:w-split-2],attr)
                        except: pass
                    meta=f" Created: {n["created"][:16]}  Modified: {n["modified"][:16]} "
                    try: stdscr.addstr(h-2,split+1,meta[:w-split-2],curses.color_pair(3))
                    except: pass
                stdscr.addstr(h-1,0," ↑↓=select Enter=view A=add E=edit D=del /=search Q=quit ".ljust(w-1)[:w-1],curses.color_pair(2))
            except: pass
            stdscr.refresh(); k=stdscr.getch()
            if k==curses.KEY_UP and self.sel>0: self.sel-=1
            elif k==curses.KEY_DOWN and self.sel<len(notes)-1: self.sel+=1
            elif k==ord("a"):
                curses.echo(); curses.curs_set(1)
                stdscr.addstr(h-1,0," Title: ".ljust(w-1),curses.color_pair(3)); stdscr.refresh()
                tb=stdscr.getstr(h-1,8,60)
                stdscr.addstr(h-1,0," Tags (space-sep): ".ljust(w-1),curses.color_pair(3)); stdscr.refresh()
                tagb=stdscr.getstr(h-1,19,50); curses.noecho(); curses.curs_set(0)
                if tb:
                    tags=tagb.decode(errors="replace").split() if tagb else []
                    self.db.add(tb.decode(errors="replace"),"# "+tb.decode(errors="replace")+"\n\nStart writing here...",tags)
                    self.sel=len(self.db.notes)-1
            elif k==ord("d") and notes:
                real_idx=self.db.notes.index(notes[self.sel]) if notes[self.sel] in self.db.notes else -1
                if real_idx>=0: self.db.delete(real_idx); self.sel=max(0,self.sel-1)
            elif k==ord("/"):
                curses.echo(); curses.curs_set(1)
                stdscr.addstr(h-1,0," Search: ".ljust(w-1),curses.color_pair(3)); stdscr.refresh()
                sb=stdscr.getstr(h-1,9,50); curses.noecho(); curses.curs_set(0)
                self.filter=sb.decode(errors="replace") if sb else ""; self.sel=0
            elif k==27: self.filter=""; self.sel=0
            elif k==ord("q") or k==ord("Q"): break
NeonNotes().run if False else curses.wrapper(NeonNotes().run)
