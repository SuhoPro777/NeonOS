#!/usr/bin/env python3
"""NeonOS Snake Game"""
import curses, random, time

def main(stdscr):
    curses.curs_set(0); stdscr.nodelay(1)
    curses.start_color()
    curses.init_pair(1, curses.COLOR_GREEN, curses.COLOR_BLACK)
    curses.init_pair(2, curses.COLOR_RED,   curses.COLOR_BLACK)
    curses.init_pair(3, curses.COLOR_YELLOW,curses.COLOR_BLACK)
    curses.init_pair(4, curses.COLOR_CYAN,  curses.COLOR_BLACK)

    h, w = stdscr.getmaxyx()
    snake = [(h//2, w//4+i) for i in range(5)]
    direction = (0, 1)
    food = (random.randint(2,h-3), random.randint(2,w-3))
    score = 0; speed = 0.15

    while True:
        stdscr.clear()
        # Border
        stdscr.attron(curses.color_pair(4))
        for i in range(w): stdscr.addch(0,i,'═' if i not in (0,w-1) else ('╔' if i==0 else '╗'))
        for i in range(w): stdscr.addch(h-2,i,'═' if i not in (0,w-1) else ('╚' if i==0 else '╝'))
        for i in range(1,h-2): stdscr.addch(i,0,'║'); stdscr.addch(i,w-1,'║')
        stdscr.attroff(curses.color_pair(4))

        # Snake
        for i,(y,x) in enumerate(snake):
            ch = '●' if i==0 else '○'
            try: stdscr.addch(y, x, ch, curses.color_pair(1) if i>0 else curses.color_pair(3))
            except: pass
        # Food
        try: stdscr.addch(food[0], food[1], '★', curses.color_pair(2))
        except: pass

        # Score
        stdscr.addstr(0, 2, f" NeonOS Snake | Score: {score} | Speed: {int(1/speed)} ", curses.color_pair(3))

        stdscr.refresh()
        time.sleep(speed)

        # Input
        key = stdscr.getch()
        if key == curses.KEY_UP    and direction != (1,0):  direction = (-1, 0)
        elif key == curses.KEY_DOWN  and direction != (-1,0): direction = (1, 0)
        elif key == curses.KEY_LEFT  and direction != (0,1):  direction = (0,-1)
        elif key == curses.KEY_RIGHT and direction != (0,-1): direction = (0, 1)
        elif key == ord('q'): break

        # Move
        head = (snake[0][0]+direction[0], snake[0][1]+direction[1])

        # Wall collision
        if not (1 <= head[0] <= h-3 and 1 <= head[1] <= w-2): break
        if head in snake[1:]: break

        snake.insert(0, head)
        if head == food:
            score += 10; speed = max(0.05, speed - 0.005)
            while True:
                food = (random.randint(1,h-3), random.randint(1,w-2))
                if food not in snake: break
        else:
            snake.pop()

    # Game over screen
    stdscr.clear()
    msg = f"GAME OVER! Score: {score}"
    stdscr.addstr(h//2, w//2-len(msg)//2, msg, curses.color_pair(2)|curses.A_BOLD)
    stdscr.addstr(h//2+1, w//2-10, "Press any key to exit")
    stdscr.nodelay(0); stdscr.getch()

if __name__ == "__main__": curses.wrapper(main)
