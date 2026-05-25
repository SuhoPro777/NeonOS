#!/usr/bin/env python3
"""NeonOS Pong - 2 Player Terminal Pong"""
import curses, random, time

def main(stdscr):
    curses.curs_set(0); stdscr.nodelay(1)
    curses.start_color()
    curses.init_pair(1, curses.COLOR_WHITE, curses.COLOR_BLACK)
    curses.init_pair(2, curses.COLOR_YELLOW, curses.COLOR_BLACK)
    curses.init_pair(3, curses.COLOR_CYAN, curses.COLOR_BLACK)

    h, w = stdscr.getmaxyx()
    p1y = p2y = h//2 - 2
    paddle_h = 4; pw = 1
    ball_y, ball_x = h//2, w//2
    ball_dy, ball_dx = random.choice([-1,1]), random.choice([-1,1])
    score1 = score2 = 0; speed = 0.05

    while True:
        stdscr.clear()
        # Middle line
        for i in range(1, h-1, 2):
            try: stdscr.addch(i, w//2, '┊', curses.color_pair(3))
            except: pass

        # Paddles
        for i in range(paddle_h):
            try:
                stdscr.addch(p1y+i, 2, '█', curses.color_pair(1))
                stdscr.addch(p2y+i, w-3, '█', curses.color_pair(1))
            except: pass

        # Ball
        try: stdscr.addch(ball_y, ball_x, '●', curses.color_pair(2))
        except: pass

        # Score
        stdscr.addstr(0, w//4, f"P1: {score1}", curses.color_pair(1))
        stdscr.addstr(0, 3*w//4-5, f"P2: {score2}", curses.color_pair(1))
        stdscr.addstr(0, w//2-7, "W/S vs UP/DOWN", curses.color_pair(3))
        stdscr.refresh()
        time.sleep(speed)

        key = stdscr.getch()
        if key == ord('q'): break
        if key == ord('w') and p1y > 1: p1y -= 1
        if key == ord('s') and p1y < h-paddle_h-2: p1y += 1
        if key == curses.KEY_UP and p2y > 1: p2y -= 1
        if key == curses.KEY_DOWN and p2y < h-paddle_h-2: p2y += 1

        ball_y += ball_dy; ball_x += ball_dx
        if ball_y <= 1 or ball_y >= h-2: ball_dy *= -1
        if ball_x == 3 and p1y <= ball_y <= p1y+paddle_h: ball_dx *= -1
        if ball_x == w-4 and p2y <= ball_y <= p2y+paddle_h: ball_dx *= -1
        if ball_x <= 1: score2 += 1; ball_x=w//2; ball_y=h//2
        if ball_x >= w-2: score1 += 1; ball_x=w//2; ball_y=h//2

if __name__ == "__main__": curses.wrapper(main)
