#!/usr/bin/env python3
"""NeonOS Chess - Terminal Chess Game"""
import curses

PIECES = {
    'K':'♔','Q':'♕','R':'♖','B':'♗','N':'♘','P':'♙',
    'k':'♚','q':'♛','r':'♜','b':'♝','n':'♞','p':'♟'
}

INITIAL = [
    ['r','n','b','q','k','b','n','r'],
    ['p','p','p','p','p','p','p','p'],
    [' ']*8,[' ']*8,[' ']*8,[' ']*8,
    ['P','P','P','P','P','P','P','P'],
    ['R','N','B','Q','K','B','N','R']
]

def valid_moves(board, r, c):
    piece = board[r][c].strip()
    if not piece: return []
    moves = []
    white = piece.isupper()

    def add(nr,nc):
        if 0<=nr<8 and 0<=nc<8:
            target = board[nr][nc].strip()
            if not target or (target.isupper() != white):
                moves.append((nr,nc))
                return not target
        return False

    p = piece.lower()
    if p == 'p':
        d = -1 if white else 1
        if 0<=r+d<8 and not board[r+d][c].strip(): moves.append((r+d,c))
        if (r==6 and white or r==1 and not white) and not board[r+d][c].strip() and not board[r+2*d][c].strip(): moves.append((r+2*d,c))
        for dc in [-1,1]:
            if 0<=r+d<8 and 0<=c+dc<8 and board[r+d][c+dc].strip() and (board[r+d][c+dc].isupper()!=white): moves.append((r+d,c+dc))
    elif p == 'n':
        for dr,dc in [(-2,-1),(-2,1),(-1,-2),(-1,2),(1,-2),(1,2),(2,-1),(2,1)]: add(r+dr,c+dc)
    elif p == 'k':
        for dr in [-1,0,1]:
            for dc in [-1,0,1]:
                if dr or dc: add(r+dr,c+dc)
    elif p in ('r','b','q'):
        dirs = []
        if p in ('r','q'): dirs += [(0,1),(0,-1),(1,0),(-1,0)]
        if p in ('b','q'): dirs += [(1,1),(1,-1),(-1,1),(-1,-1)]
        for dr,dc in dirs:
            nr,nc = r+dr,c+dc
            while add(nr,nc): nr+=dr; nc+=dc
    return moves

def main(stdscr):
    curses.curs_set(0); curses.start_color()
    curses.init_pair(1, curses.COLOR_BLACK, curses.COLOR_WHITE)
    curses.init_pair(2, curses.COLOR_BLACK, curses.COLOR_CYAN)
    curses.init_pair(3, curses.COLOR_WHITE, curses.COLOR_BLACK)
    curses.init_pair(4, curses.COLOR_WHITE, curses.COLOR_BLUE)
    curses.init_pair(5, curses.COLOR_RED,   curses.COLOR_YELLOW)
    curses.init_pair(6, curses.COLOR_WHITE, curses.COLOR_GREEN)
    curses.init_pair(7, curses.COLOR_WHITE, curses.COLOR_BLUE)

    board = [list(row) for row in INITIAL]
    cy=cx=0; sel=None; highlights=[]; white_turn=True
    status="White's turn | Arrow keys: move | Enter: select | Q: quit"

    while True:
        stdscr.clear()
        h,w = stdscr.getmaxyx()
        ox = (w - 26) // 2; oy = 2

        stdscr.addstr(0, w//2-10, "NeonOS Chess", curses.color_pair(7)|curses.A_BOLD)
        # Col labels
        for i,ch in enumerate("ABCDEFGH"):
            try: stdscr.addch(oy-1, ox+4+i*3, ch, curses.color_pair(3))
            except: pass

        for r in range(8):
            try: stdscr.addstr(oy+r, ox, str(8-r), curses.color_pair(3))
            except: pass
            for c in range(8):
                light = (r+c)%2==0
                is_sel = sel==(r,c)
                is_hi  = (r,c) in highlights
                is_cur = (r,c)==(cy,cx)

                if is_sel:    pair=5
                elif is_hi:   pair=6
                elif is_cur:  pair=4
                elif light:   pair=1
                else:         pair=3

                piece = board[r][c].strip()
                ch = PIECES.get(piece, ' ') if piece else ' '
                try:
                    stdscr.addstr(oy+r, ox+2+c*3, f" {ch} ", curses.color_pair(pair))
                except: pass

        stdscr.addstr(oy+9, 0, status[:w-1], curses.color_pair(7))
        stdscr.addstr(oy+10, 0, "Captured: ", curses.color_pair(3))
        stdscr.refresh()

        key = stdscr.getch()
        if key==ord('q'): break
        elif key==curses.KEY_UP    and cy>0: cy-=1
        elif key==curses.KEY_DOWN  and cy<7: cy+=1
        elif key==curses.KEY_LEFT  and cx>0: cx-=1
        elif key==curses.KEY_RIGHT and cx<7: cx+=1
        elif key in (10,13,' '):
            if sel:
                if (cy,cx) in highlights:
                    board[cy][cx] = board[sel[0]][sel[1]]
                    board[sel[0]][sel[1]] = ' '
                    # Pawn promotion
                    if board[cy][cx].lower()=='p' and cy in (0,7):
                        board[cy][cx] = 'Q' if white_turn else 'q'
                    white_turn = not white_turn
                    status = ("White's" if white_turn else "Black's") + " turn"
                sel=None; highlights=[]
            else:
                piece = board[cy][cx].strip()
                if piece and piece.isupper()==white_turn:
                    sel=(cy,cx); highlights=valid_moves(board,cy,cx)
                    status=f"Selected {PIECES.get(piece,piece)} - choose destination"

if __name__ == "__main__": curses.wrapper(main)
