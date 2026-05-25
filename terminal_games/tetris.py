#!/usr/bin/env python3
"""NeonOS Tetris"""
import curses, random, time

SHAPES = {
    'I': [[1,1,1,1]],
    'O': [[1,1],[1,1]],
    'T': [[0,1,0],[1,1,1]],
    'S': [[0,1,1],[1,1,0]],
    'Z': [[1,1,0],[0,1,1]],
    'J': [[1,0,0],[1,1,1]],
    'L': [[0,0,1],[1,1,1]],
}
COLORS = {'I':1,'O':2,'T':3,'S':4,'Z':5,'J':6,'L':7}

def rotate(shape):
    return [list(row) for row in zip(*shape[::-1])]

def valid(board, shape, y, x):
    for r,row in enumerate(shape):
        for c,cell in enumerate(row):
            if cell:
                ny, nx = y+r, x+c
                if ny<0 or ny>=20 or nx<0 or nx>=10 or board[ny][nx]: return False
    return True

def place(board, shape, y, x, color):
    for r,row in enumerate(shape):
        for c,cell in enumerate(row):
            if cell: board[y+r][x+c] = color

def clear_lines(board):
    full = [i for i,row in enumerate(board) if all(row)]
    for i in full:
        board.pop(i); board.insert(0,[0]*10)
    return len(full)

def main(stdscr):
    curses.curs_set(0); stdscr.nodelay(1)
    curses.start_color()
    colors = [(curses.COLOR_CYAN,curses.COLOR_BLACK),(curses.COLOR_YELLOW,curses.COLOR_BLACK),
              (curses.COLOR_MAGENTA,curses.COLOR_BLACK),(curses.COLOR_GREEN,curses.COLOR_BLACK),
              (curses.COLOR_RED,curses.COLOR_BLACK),(curses.COLOR_BLUE,curses.COLOR_BLACK),
              (curses.COLOR_WHITE,curses.COLOR_BLACK)]
    for i,(fg,bg) in enumerate(colors,1): curses.init_pair(i,fg,bg)

    board = [[0]*10 for _ in range(20)]
    pieces = list(SHAPES.keys())
    cur_piece = random.choice(pieces)
    cur_shape = SHAPES[cur_piece]
    cur_y, cur_x = 0, 4
    next_piece = random.choice(pieces)
    score = level = lines = 0
    speed = 0.5; last = time.time()

    while True:
        h, w = stdscr.getmaxyx()
        stdscr.clear()

        # Draw board border
        for r in range(22):
            stdscr.addch(r, 0, '|'); stdscr.addch(r, 21, '|')
        for c in range(22): stdscr.addch(21, c, '-')

        # Draw board
        for r,row in enumerate(board):
            for c,cell in enumerate(row):
                if cell:
                    try: stdscr.addch(r, c*2+1, '█', curses.color_pair(cell))
                    except: pass

        # Draw current piece
        for r,row in enumerate(cur_shape):
            for c,cell in enumerate(row):
                if cell:
                    try: stdscr.addch(cur_y+r, (cur_x+c)*2+1, '█', curses.color_pair(COLORS[cur_piece]))
                    except: pass

        # Side panel
        stdscr.addstr(1, 24, f"NeonOS Tetris")
        stdscr.addstr(3, 24, f"Score: {score}")
        stdscr.addstr(4, 24, f"Level: {level}")
        stdscr.addstr(5, 24, f"Lines: {lines}")
        stdscr.addstr(7, 24, "Next:")
        for r,row in enumerate(SHAPES[next_piece]):
            for c,cell in enumerate(row):
                if cell:
                    try: stdscr.addch(8+r, 24+c*2, '█', curses.color_pair(COLORS[next_piece]))
                    except: pass
        stdscr.addstr(13,24,"←→ Move")
        stdscr.addstr(14,24,"↑  Rotate")
        stdscr.addstr(15,24,"↓  Drop")
        stdscr.addstr(16,24,"Q  Quit")
        stdscr.refresh()

        key = stdscr.getch()
        if key == ord('q'): break
        elif key == curses.KEY_LEFT:
            if valid(board, cur_shape, cur_y, cur_x-1): cur_x -= 1
        elif key == curses.KEY_RIGHT:
            if valid(board, cur_shape, cur_y, cur_x+1): cur_x += 1
        elif key == curses.KEY_UP:
            rot = rotate(cur_shape)
            if valid(board, rot, cur_y, cur_x): cur_shape = rot
        elif key == curses.KEY_DOWN:
            while valid(board, cur_shape, cur_y+1, cur_x): cur_y += 1

        now = time.time()
        if now - last >= speed:
            last = now
            if valid(board, cur_shape, cur_y+1, cur_x):
                cur_y += 1
            else:
                place(board, cur_shape, cur_y, cur_x, COLORS[cur_piece])
                cleared = clear_lines(board)
                lines += cleared
                score += [0,100,300,500,800][cleared]
                level = lines // 10
                speed = max(0.05, 0.5 - level*0.04)
                cur_piece = next_piece
                cur_shape = SHAPES[cur_piece]
                cur_y, cur_x = 0, 4
                next_piece = random.choice(pieces)
                if not valid(board, cur_shape, cur_y, cur_x): break

    stdscr.nodelay(0)
    stdscr.addstr(10, 5, f"GAME OVER! Score:{score}", curses.A_BOLD)
    stdscr.getch()

if __name__ == "__main__": curses.wrapper(main)
