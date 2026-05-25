#!/usr/bin/env python3
"""NeonOS Hangman"""
import curses, random

WORDS = [
    "kernel","bootloader","filesystem","scheduler","interrupt",
    "paging","cryptography","vulnerability","penetration","forensics",
    "assembly","compiler","debugger","virtualbox","hypervisor",
    "cybersecurity","encryption","firewall","authentication","authorization",
    "shellcode","exploit","payload","backdoor","rootkit",
    "network","protocol","bandwidth","latency","throughput",
    "algorithm","recursion","polymorphism","inheritance","abstraction"
]

HANGMAN = [
    """
  +---+
  |   |
      |
      |
      |
      |
=========""","""
  +---+
  |   |
  O   |
      |
      |
      |
=========""","""
  +---+
  |   |
  O   |
  |   |
      |
      |
=========""","""
  +---+
  |   |
  O   |
 /|   |
      |
      |
=========""","""
  +---+
  |   |
  O   |
 /|\\  |
      |
      |
=========""","""
  +---+
  |   |
  O   |
 /|\\  |
 /    |
      |
=========""","""
  +---+
  |   |
  O   |
 /|\\  |
 / \\  |
      |
========="""
]

def main(stdscr):
    curses.start_color()
    curses.init_pair(1,curses.COLOR_GREEN, curses.COLOR_BLACK)
    curses.init_pair(2,curses.COLOR_RED,   curses.COLOR_BLACK)
    curses.init_pair(3,curses.COLOR_CYAN,  curses.COLOR_BLACK)
    curses.init_pair(4,curses.COLOR_WHITE, curses.COLOR_BLACK)
    curses.init_pair(5,curses.COLOR_YELLOW,curses.COLOR_BLACK)
    curses.curs_set(0)

    while True:
        word = random.choice(WORDS).upper()
        guessed = set(); wrong = 0; won = False

        while wrong < 6 and not won:
            stdscr.clear(); h,w=stdscr.getmaxyx()
            stdscr.addstr(0, w//2-8, "NeonOS Hangman", curses.color_pair(3)|curses.A_BOLD)

            # Draw hangman
            for i,line in enumerate(HANGMAN[wrong].split('\n')):
                color = curses.color_pair(2) if wrong>3 else curses.color_pair(4)
                try: stdscr.addstr(i+1, 2, line, color)
                except: pass

            # Word display
            display = ' '.join(c if c in guessed else '_' for c in word)
            stdscr.addstr(10, w//2-len(display)//2, display, curses.color_pair(5)|curses.A_BOLD)

            # Wrong guesses
            wrong_str = ' '.join(sorted(guessed - set(word)))
            stdscr.addstr(12, 2, f"Wrong: {wrong_str}", curses.color_pair(2))
            stdscr.addstr(13, 2, f"Tries left: {6-wrong}", curses.color_pair(1))

            # All letters
            stdscr.addstr(15, 2, "A B C D E F G H I J K L M", curses.color_pair(4))
            stdscr.addstr(16, 2, "N O P Q R S T U V W X Y Z", curses.color_pair(4))

            # Mark guessed
            row15 = list("A B C D E F G H I J K L M")
            row16 = list("N O P Q R S T U V W X Y Z")
            for g in guessed:
                idx15 = "ABCDEFGHIJKLM".find(g)
                idx16 = "NOPQRSTUVWXYZ".find(g)
                color = curses.color_pair(1) if g in word else curses.color_pair(2)
                if idx15>=0:
                    try: stdscr.addch(15, 2+idx15*2, g, color)
                    except: pass
                if idx16>=0:
                    try: stdscr.addch(16, 2+idx16*2, g, color)
                    except: pass

            stdscr.addstr(18, 2, "Press a letter to guess:", curses.color_pair(3))
            stdscr.refresh()

            key = stdscr.getch()
            if key == ord('q'): return
            if 65<=key<=90 or 97<=key<=122:
                letter = chr(key).upper()
                if letter not in guessed:
                    guessed.add(letter)
                    if letter not in word: wrong+=1

            if all(c in guessed for c in word): won=True

        # Result
        stdscr.clear()
        if won:
            stdscr.addstr(5,5,f"🎉 YOU WIN! The word was: {word}", curses.color_pair(1)|curses.A_BOLD)
        else:
            stdscr.addstr(5,5,f"💀 GAME OVER! The word was: {word}", curses.color_pair(2)|curses.A_BOLD)
        stdscr.addstr(7,5,"Play again? (y/n): ", curses.color_pair(3))
        stdscr.refresh()
        if stdscr.getch() != ord('y'): break

if __name__ == "__main__": curses.wrapper(main)
