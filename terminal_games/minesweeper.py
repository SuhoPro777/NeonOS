#!/usr/bin/env python3
"""NeonOS Minesweeper"""
import curses, random

def make_board(h, w, mines, avoid):
    board = [[0]*w for _ in range(h)]
    mine_cells = set()
    while len(mine_cells) < mines:
        r,c = random.randint(0,h-1), random.randint(0,w-1)
        if (r,c) != avoid: mine_cells.add((r,c))
    for r,c in mine_cells:
        board[r][c] = -1
        for dr in [-1,0,1]:
            for dc in [-1,0,1]:
                nr,nc = r+dr, c+dc
                if 0<=nr<h and 0<=nc<w and board[nr][nc] != -1:
                    board[nr][nc] += 1
    return board, mine_cells

def main(stdscr):
    curses.curs_set(0)
    curses.start_color()
    num_colors = [(curses.COLOR_BLUE,curses.COLOR_BLACK),
                  (curses.COLOR_GREEN,curses.COLOR_BLACK),
                  (curses.COLOR_RED,curses.COLOR_BLACK),
                  (curses.COLOR_YELLOW,curses.COLOR_BLACK),
                  (curses.COLOR_MAGENTA,curses.COLOR_BLACK),
                  (curses.COLOR_CYAN,curses.COLOR_BLACK),
                  (curses.COLOR_WHITE,curses.COLOR_BLACK)]
    for i,(fg,bg) in enumerate(num_colors,1): curses.init_pair(i,fg,bg)
    curses.init_pair(8, curses.COLOR_RED, curses.COLOR_RED)
    curses.init_pair(9, curses.COLOR_BLACK, curses.COLOR_WHITE)

    ROWS, COLS, MINES = 16, 30, 99
    board = None; mine_cells = set()
    revealed = [[False]*COLS for _ in range(ROWS)]
    flagged  = [[False]*COLS for _ in range(ROWS)]
    cy = cx = 0; first = True; game_over = won = False

    def reveal(r, c):
        if revealed[r][c] or flagged[r][c]: return
        revealed[r][c] = True
        if board[r][c] == 0:
            for dr in [-1,0,1]:
                for dc in [-1,0,1]:
                    nr,nc = r+dr, c+dc
                    if 0<=nr<ROWS and 0<=nc<COLS and not revealed[nr][nc]:
                        reveal(nr,nc)

    while True:
        stdscr.clear()
        stdscr.addstr(0, 0, f"NeonOS Minesweeper | Mines: {MINES} | ENTER=reveal F=flag Q=quit")

        for r in range(ROWS):
            for c in range(COLS):
                attr = curses.A_NORMAL
                if r==cy and c==cx: attr |= curses.A_REVERSE
                if flagged[r][c]:   ch = '🚩'; pair = 2
                elif not revealed[r][c]: ch = '▪'; pair = 9
                elif board and board[r][c]==-1: ch = '*'; pair = 8
                elif board and board[r][c] > 0:
                    ch = str(board[r][c]); pair = board[r][c]
                else: ch = ' '; pair = 1
                try: stdscr.addch(r+1, c*2, ch, curses.color_pair(pair)|attr)
                except: pass

        if game_over: stdscr.addstr(ROWS+1, 0, "💥 GAME OVER! Press R to restart", curses.A_BOLD)
        elif won:     stdscr.addstr(ROWS+1, 0, "🎉 YOU WIN! Press R to restart", curses.A_BOLD)
        stdscr.refresh()

        key = stdscr.getch()
        if key == ord('q'): break
        elif key == ord('r'): board=None; revealed=[[False]*COLS for _ in range(ROWS)]; flagged=[[False]*COLS for _ in range(ROWS)]; first=True; game_over=won=False; cy=cx=0
        elif game_over or won: continue
        elif key == curses.KEY_UP:    cy = max(0, cy-1)
        elif key == curses.KEY_DOWN:  cy = min(ROWS-1, cy+1)
        elif key == curses.KEY_LEFT:  cx = max(0, cx-1)
        elif key == curses.KEY_RIGHT: cx = min(COLS-1, cx+1)
        elif key == ord('f'):
            if not revealed[cy][cx]: flagged[cy][cx] = not flagged[cy][cx]
        elif key in (10,13,' '):
            if first:
                board, mine_cells = make_board(ROWS, COLS, MINES, (cy,cx))
                first = False
            if board[cy][cx] == -1: game_over = True
            else: reveal(cy, cx)
            if sum(revealed[r][c] for r in range(ROWS) for c in range(COLS)) == ROWS*COLS - MINES:
                won = True

if __name__ == "__main__": curses.wrapper(main)
