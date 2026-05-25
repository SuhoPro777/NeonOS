#!/usr/bin/env python3
"""NeonOS Dungeon - Roguelike Terminal RPG"""
import curses, random, sys
from dataclasses import dataclass, field
from typing import List, Tuple, Dict

@dataclass
class Player:
    y: int; x: int; hp: int=20; max_hp: int=20
    attack: int=3; defense: int=1; level: int=1
    xp: int=0; xp_next: int=10; gold: int=0
    name: str="Hero"

@dataclass
class Monster:
    y: int; x: int; hp: int; max_hp: int
    attack: int; name: str; symbol: str; color: int; xp: int; gold: int

MONSTERS = [
    ("Rat",    'r',1, 5, 5,1,1,2),
    ("Goblin", 'g',2,10,10,2,2,5),
    ("Orc",    'O',3,20,20,4,3,15),
    ("Troll",  'T',4,35,35,6,4,25),
    ("Dragon", 'D',5,60,60,10,5,100),
]

ITEMS = {'!':'Health Potion','$':'Gold','♦':'Magic Sword','⚔':'Armor','⌂':'Stairs'}

def gen_dungeon(h, w, rooms=8):
    dungeon = [['#']*w for _ in range(h)]
    room_list = []

    for _ in range(50):
        rh = random.randint(4,10); rw = random.randint(6,14)
        ry = random.randint(1,h-rh-1); rx = random.randint(1,w-rw-1)
        overlap = any(
            abs(ry-(r[0]+r[2]//2)) < (rh+r[2])//2+1 and
            abs(rx-(r[1]+r[3]//2)) < (rw+r[3])//2+1
            for r in room_list
        )
        if not overlap:
            for y in range(ry,ry+rh):
                for x in range(rx,rx+rw):
                    dungeon[y][x] = '.'
            room_list.append((ry,rx,rh,rw))
            if len(room_list) >= rooms: break

    # Connect rooms with corridors
    for i in range(1, len(room_list)):
        r1,r2 = room_list[i-1], room_list[i]
        y1,x1 = r1[0]+r1[2]//2, r1[1]+r1[3]//2
        y2,x2 = r2[0]+r2[2]//2, r2[1]+r2[3]//2
        while x1 != x2:
            dungeon[y1][x1] = '.'; x1 += 1 if x2>x1 else -1
        while y1 != y2:
            dungeon[y1][x1] = '.'; y1 += 1 if y2>y1 else -1

    return dungeon, room_list

def spawn_monsters(dungeon, rooms, count=8) -> List[Monster]:
    monsters = []; h=len(dungeon); w=len(dungeon[0])
    for _ in range(count):
        for __ in range(100):
            r = random.choice(rooms)
            y = random.randint(r[0]+1, r[0]+r[2]-2)
            x = random.randint(r[1]+1, r[1]+r[3]-2)
            if dungeon[y][x] == '.' and not any(m.y==y and m.x==x for m in monsters):
                tier = random.choices(MONSTERS, weights=[30,30,20,15,5])[0]
                monsters.append(Monster(y=y, x=x, hp=tier[3], max_hp=tier[3],
                    attack=tier[5], name=tier[0], symbol=tier[1],
                    color=tier[2], xp=tier[6]*5, gold=tier[7]))
                break
    return monsters

def main(stdscr):
    curses.curs_set(0); curses.start_color()
    curses.init_pair(1, curses.COLOR_GREEN,  curses.COLOR_BLACK)  # Player
    curses.init_pair(2, curses.COLOR_RED,    curses.COLOR_BLACK)  # Monsters
    curses.init_pair(3, curses.COLOR_YELLOW, curses.COLOR_BLACK)  # Items/Gold
    curses.init_pair(4, curses.COLOR_CYAN,   curses.COLOR_BLACK)  # UI
    curses.init_pair(5, curses.COLOR_WHITE,  curses.COLOR_BLACK)  # Walls
    curses.init_pair(6, curses.COLOR_MAGENTA,curses.COLOR_BLACK)  # Special
    curses.init_pair(7, curses.COLOR_WHITE,  curses.COLOR_BLUE)   # Status bar

    H, W = 30, 60; floor = 1
    dungeon, rooms = gen_dungeon(H, W)
    start = rooms[0]
    player = Player(y=start[0]+start[2]//2, x=start[1]+start[3]//2)
    monsters = spawn_monsters(dungeon, rooms)
    items = {}

    # Place items
    for room in rooms[1:]:
        if random.random() < 0.6:
            y = random.randint(room[0]+1, room[0]+room[2]-2)
            x = random.randint(room[1]+1, room[1]+room[3]-2)
            item = random.choice(['!','$','♦'])
            items[(y,x)] = item

    # Place stairs in last room
    last = rooms[-1]
    items[(last[0]+last[2]//2, last[1]+last[3]//2)] = '⌂'

    messages = [f"Welcome to Floor {floor}! Arrow keys to move, bump monsters to attack."]
    fov = set(); explored = set()

    def update_fov():
        fov.clear()
        for dy in range(-8, 9):
            for dx in range(-8, 9):
                if dy*dy + dx*dx <= 64:
                    ny, nx = player.y+dy, player.x+dx
                    if 0<=ny<H and 0<=nx<W:
                        fov.add((ny,nx)); explored.add((ny,nx))

    update_fov()

    while True:
        h, w = stdscr.getmaxyx()
        stdscr.clear()

        # Camera
        cam_y = max(0, min(player.y-h//2+4, H-h+4))
        cam_x = max(0, min(player.x-w//2+2, W-w+2))

        # Draw dungeon
        for ry in range(min(h-4, H)):
            for rx in range(min(w-2, W)):
                my, mx = ry+cam_y, rx+cam_x
                if not (0<=my<H and 0<=mx<W): continue
                cell = dungeon[my][mx]
                if (my,mx) in fov:
                    if cell == '#': ch,pair = '▓',5
                    else: ch,pair = '.',1
                elif (my,mx) in explored:
                    ch,pair = (('▒',5) if cell=='#' else (',',5))
                else: continue
                try: stdscr.addch(ry, rx, ch, curses.color_pair(pair))
                except: pass

        # Draw items
        for (iy,ix),item in items.items():
            if (iy,ix) in fov:
                ry,rx = iy-cam_y, ix-cam_x
                if 0<=ry<h-4 and 0<=rx<w-2:
                    try: stdscr.addch(ry, rx, item, curses.color_pair(3))
                    except: pass

        # Draw monsters
        for m in monsters:
            if (m.y,m.x) in fov:
                ry,rx = m.y-cam_y, m.x-cam_x
                if 0<=ry<h-4 and 0<=rx<w-2:
                    try: stdscr.addch(ry, rx, m.symbol, curses.color_pair(2))
                    except: pass

        # Draw player
        py,px = player.y-cam_y, player.x-cam_x
        try: stdscr.addch(py, px, '@', curses.color_pair(1)|curses.A_BOLD)
        except: pass

        # Status bar
        hp_bar = '█'*int(player.hp/player.max_hp*10) + '░'*(10-int(player.hp/player.max_hp*10))
        status = (f" HP[{hp_bar}] {player.hp}/{player.max_hp} | "
                  f"Lv:{player.level} XP:{player.xp}/{player.xp_next} | "
                  f"Gold:{player.gold} | Floor:{floor} | ATK:{player.attack} DEF:{player.defense}")
        try: stdscr.addstr(h-3, 0, status.ljust(w), curses.color_pair(7))
        except: pass

        # Messages
        for i, msg in enumerate(messages[-2:]):
            try: stdscr.addstr(h-2+i, 0, f"  {msg}"[:w-1], curses.color_pair(4))
            except: pass

        stdscr.refresh()

        key = stdscr.getch()
        if key == ord('q'): break

        dy=dx=0
        if key==curses.KEY_UP:    dy=-1
        elif key==curses.KEY_DOWN: dy=1
        elif key==curses.KEY_LEFT: dx=-1
        elif key==curses.KEY_RIGHT:dx=1
        else: continue

        ny,nx = player.y+dy, player.x+dx
        if not (0<=ny<H and 0<=nx<W): continue
        if dungeon[ny][nx] == '#': continue

        # Combat
        target = next((m for m in monsters if m.y==ny and m.x==nx), None)
        if target:
            dmg = max(1, player.attack - target.hp//10)
            target.hp -= dmg
            messages.append(f"You hit {target.name} for {dmg}! ({target.hp}/{target.max_hp} HP)")
            if target.hp <= 0:
                player.xp += target.xp; player.gold += target.gold
                messages.append(f"{target.name} defeated! +{target.xp}XP +{target.gold}G")
                monsters.remove(target)
                if player.xp >= player.xp_next:
                    player.level+=1; player.max_hp+=5; player.hp=player.max_hp
                    player.attack+=1; player.xp=0; player.xp_next=int(player.xp_next*1.5)
                    messages.append(f"LEVEL UP! Now level {player.level}!")
        else:
            player.y,player.x = ny,nx
            # Pick up items
            if (ny,nx) in items:
                item = items.pop((ny,nx))
                if item=='!': player.hp=min(player.max_hp,player.hp+10); messages.append("Used Health Potion! +10 HP")
                elif item=='$': g=random.randint(5,20); player.gold+=g; messages.append(f"Found {g} gold!")
                elif item=='♦': player.attack+=2; messages.append("Found Magic Sword! +2 ATK")
                elif item=='⌂':
                    floor+=1; dungeon,rooms=gen_dungeon(H,W)
                    start=rooms[0]; player.y=start[0]+start[2]//2; player.x=start[1]+start[3]//2
                    monsters=spawn_monsters(dungeon,rooms,min(8+floor*2,20)); items={}
                    for room in rooms[1:]:
                        if random.random()<0.6:
                            iy=random.randint(room[0]+1,room[0]+room[2]-2)
                            ix=random.randint(room[1]+1,room[1]+room[3]-2)
                            items[(iy,ix)]=random.choice(['!','$','♦'])
                    last=rooms[-1]; items[(last[0]+last[2]//2,last[1]+last[3]//2)]='⌂'
                    messages.append(f"Descended to Floor {floor}!")

        # Monster AI
        for m in monsters:
            if (m.y,m.x) in fov:
                dy2 = (1 if player.y>m.y else -1 if player.y<m.y else 0)
                dx2 = (1 if player.x>m.x else -1 if player.x<m.x else 0)
                ny2,nx2 = m.y+dy2, m.x+dx2
                if ny2==player.y and nx2==player.x:
                    dmg = max(1, m.attack - player.defense)
                    player.hp -= dmg
                    messages.append(f"{m.name} hits you for {dmg}!")
                    if player.hp <= 0:
                        stdscr.nodelay(0)
                        stdscr.addstr(h//2, w//2-10, "YOU DIED! Press any key", curses.A_BOLD|curses.color_pair(2))
                        stdscr.getch(); return
                elif dungeon[ny2][nx2]=='.' and not any(om.y==ny2 and om.x==nx2 for om in monsters):
                    m.y,m.x = ny2,nx2

        update_fov()
        if len(messages) > 10: messages = messages[-5:]

if __name__ == "__main__": curses.wrapper(main)
