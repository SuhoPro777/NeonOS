#!/usr/bin/env python3
"""NeonOS 2048"""
import curses, random

def new_board(): return [[0]*4 for _ in range(4)]

def add_tile(b):
    empty = [(r,c) for r in range(4) for c in range(4) if b[r][c]==0]
    if empty:
        r,c = random.choice(empty)
        b[r][c] = 4 if random.random()<0.1 else 2

def compress(row):
    row = [x for x in row if x]; row += [0]*(4-len(row)); return row

def merge(row):
    row = compress(row); score = 0
    for i in range(3):
        if row[i] and row[i]==row[i+1]: row[i]*=2; score+=row[i]; row[i+1]=0
    return compress(row), score

def move(b, d):
    score=0; moved=False; old=[r[:] for r in b]
    if d in ('left','right'):
        for r in range(4):
            row = b[r] if d=='left' else b[r][::-1]
            new_row,s = merge(row); score+=s
            b[r] = new_row if d=='left' else new_row[::-1]
    else:
        for c in range(4):
            col = [b[r][c] for r in range(4)]
            if d=='up': col,s=merge(col)
            else: col,s=merge(col[::-1]); col=col[::-1]; s=s
            score+=s
            for r in range(4): b[r][c]=col[r]
    moved = b != old
    return moved, score

COLORS = {0:1,2:2,4:2,8:3,16:3,32:4,64:4,128:5,256:5,512:6,1024:6,2048:7}

def main(stdscr):
    curses.curs_set(0); curses.start_color()
    curses.init_pair(1,curses.COLOR_WHITE,curses.COLOR_BLACK)
    curses.init_pair(2,curses.COLOR_BLACK,curses.COLOR_WHITE)
    curses.init_pair(3,curses.COLOR_BLACK,curses.COLOR_YELLOW)
    curses.init_pair(4,curses.COLOR_BLACK,curses.COLOR_GREEN)
    curses.init_pair(5,curses.COLOR_WHITE,curses.COLOR_BLUE)
    curses.init_pair(6,curses.COLOR_WHITE,curses.COLOR_MAGENTA)
    curses.init_pair(7,curses.COLOR_BLACK,curses.COLOR_CYAN)

    board = new_board(); add_tile(board); add_tile(board)
    score=0; best=0

    while True:
        h,w = stdscr.getmaxyx()
        stdscr.clear()
        ox=(w-25)//2; oy=2
        stdscr.addstr(0,ox,"2048 - NeonOS Edition",curses.color_pair(5)|curses.A_BOLD)
        stdscr.addstr(1,ox,f"Score: {score}  Best: {best}",curses.color_pair(1))

        for r in range(4):
            for c in range(4):
                v = board[r][c]
                pair = COLORS.get(v,7)
                s = str(v) if v else '.'
                try: stdscr.addstr(oy+r*2, ox+c*6, f"{s:^6}", curses.color_pair(pair)|curses.A_BOLD)
                except: pass

        stdscr.addstr(oy+9,ox,"Arrow keys to move | R:restart | Q:quit")
        stdscr.refresh()

        key = stdscr.getch()
        d = None
        if key==curses.KEY_LEFT: d='left'
        elif key==curses.KEY_RIGHT: d='right'
        elif key==curses.KEY_UP: d='up'
        elif key==curses.KEY_DOWN: d='down'
        elif key==ord('r'): board=new_board(); add_tile(board); add_tile(board); score=0; continue
        elif key==ord('q'): break

        if d:
            moved,s = move(board,d)
            if moved: add_tile(board); score+=s; best=max(best,score)
            if all(board[r][c] for r in range(4) for c in range(4)):
                stdscr.addstr(oy+5,ox,"GAME OVER! Press R",curses.A_BOLD|curses.color_pair(6))
                stdscr.refresh(); stdscr.getch()

if __name__ == "__main__": curses.wrapper(main)
