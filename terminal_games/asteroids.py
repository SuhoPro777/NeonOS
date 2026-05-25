#!/usr/bin/env python3
"""NeonOS Asteroids - Terminal Space Shooter"""
import curses, random, math, time

def main(stdscr):
    curses.curs_set(0); stdscr.nodelay(1)
    curses.start_color()
    curses.init_pair(1,curses.COLOR_WHITE,curses.COLOR_BLACK)
    curses.init_pair(2,curses.COLOR_CYAN, curses.COLOR_BLACK)
    curses.init_pair(3,curses.COLOR_RED,  curses.COLOR_BLACK)
    curses.init_pair(4,curses.COLOR_YELLOW,curses.COLOR_BLACK)
    curses.init_pair(5,curses.COLOR_GREEN,curses.COLOR_BLACK)

    h,w = stdscr.getmaxyx(); h-=2
    ship = {'y':h//2,'x':w//2,'dy':0,'dx':0,'angle':0,'alive':True}
    bullets=[]; asteroids=[]; particles=[]; score=0; lives=3; level=1

    def spawn_asteroids(n,sz=3):
        for _ in range(n):
            while True:
                y=random.randint(0,h); x=random.randint(0,w)
                if abs(y-ship['y'])>10 or abs(x-ship['x'])>15: break
            angle=random.uniform(0,2*math.pi)
            speed=random.uniform(0.3,0.8+level*0.1)
            asteroids.append({'y':y,'x':x,'dy':math.sin(angle)*speed,'dx':math.cos(angle)*speed,'size':sz})

    spawn_asteroids(4+level)

    last=time.time()
    while True:
        now=time.time(); dt=min(now-last,0.1); last=now
        stdscr.clear()

        # Input
        key=stdscr.getch()
        if key==ord('q'): break
        elif key==curses.KEY_LEFT:  ship['angle']-=0.2
        elif key==curses.KEY_RIGHT: ship['angle']+=0.2
        elif key==curses.KEY_UP:
            ship['dy']+=math.sin(ship['angle'])*0.5
            ship['dx']+=math.cos(ship['angle'])*0.5
        elif key==ord(' ') and len(bullets)<5:
            bullets.append({'y':ship['y'],'x':ship['x'],
                'dy':math.sin(ship['angle'])*3,'dx':math.cos(ship['angle'])*3,'life':30})

        # Update ship
        ship['dy']*=0.97; ship['dx']*=0.97
        ship['y']=(ship['y']+ship['dy'])%h
        ship['x']=(ship['x']+ship['dx'])%w

        # Update bullets
        for b in bullets[:]:
            b['y']=(b['y']+b['dy'])%h; b['x']=(b['x']+b['dx'])%w
            b['life']-=1
            if b['life']<=0: bullets.remove(b)

        # Update asteroids
        for a in asteroids:
            a['y']=(a['y']+a['dy'])%h; a['x']=(a['x']+a['dx'])%w

        # Update particles
        for p in particles[:]:
            p['y']+=p['dy']; p['x']+=p['dx']; p['life']-=1
            if p['life']<=0: particles.remove(p)

        # Bullet-asteroid collision
        for b in bullets[:]:
            for a in asteroids[:]:
                sz=a['size']*2
                if abs(b['y']-a['y'])<sz and abs(b['x']-a['x'])<sz*1.5:
                    bullets.remove(b) if b in bullets else None
                    asteroids.remove(a)
                    score+=(4-a['size'])*10
                    # Split
                    if a['size']>1:
                        for _ in range(2):
                            ang=random.uniform(0,2*math.pi)
                            sp=random.uniform(0.5,1.2)
                            asteroids.append({'y':a['y'],'x':a['x'],
                                'dy':math.sin(ang)*sp,'dx':math.cos(ang)*sp,'size':a['size']-1})
                    # Particles
                    for _ in range(8):
                        ang=random.uniform(0,2*math.pi)
                        particles.append({'y':a['y'],'x':a['x'],
                            'dy':math.sin(ang)*2,'dx':math.cos(ang)*2,'life':10})
                    break

        # Ship-asteroid collision
        if ship['alive']:
            for a in asteroids:
                sz=a['size']*2
                if abs(ship['y']-a['y'])<sz and abs(ship['x']-a['x'])<sz*1.5:
                    lives-=1; ship['y']=h//2; ship['x']=w//2
                    ship['dy']=ship['dx']=0
                    if lives<=0: ship['alive']=False

        # Next level
        if not asteroids:
            level+=1; spawn_asteroids(4+level)
            score+=100

        # Draw particles
        for p in particles:
            try: stdscr.addch(int(p['y']),int(p['x']),'.',curses.color_pair(4))
            except: pass

        # Draw asteroids
        SIZES=['·','○','◎','●']
        for a in asteroids:
            try: stdscr.addch(int(a['y']),int(a['x']),SIZES[a['size']],curses.color_pair(2))
            except: pass

        # Draw bullets
        for b in bullets:
            try: stdscr.addch(int(b['y']),int(b['x']),'*',curses.color_pair(3))
            except: pass

        # Draw ship
        if ship['alive']:
            ang=ship['angle']
            pts=[
                (int(ship['y']+math.sin(ang)*2),     int(ship['x']+math.cos(ang)*2)),
                (int(ship['y']+math.sin(ang+2.5)*1.5),int(ship['x']+math.cos(ang+2.5)*1.5)),
                (int(ship['y']+math.sin(ang-2.5)*1.5),int(ship['x']+math.cos(ang-2.5)*1.5)),
            ]
            for py,px in pts:
                try: stdscr.addch(py%h, px%w, '+', curses.color_pair(5)|curses.A_BOLD)
                except: pass
            try: stdscr.addch(int(ship['y']),int(ship['x']),'▲',curses.color_pair(1)|curses.A_BOLD)
            except: pass

        # HUD
        stdscr.addstr(h, 0, f" Score:{score}  Lives:{'♥'*lives}  Level:{level}  ←→Rotate ↑Thrust SPACE:Fire Q:Quit")

        stdscr.refresh()
        time.sleep(0.05)

        if not ship['alive']:
            stdscr.nodelay(0)
            stdscr.addstr(h//2,w//2-12,f" GAME OVER  Score:{score}  Press any key ",curses.A_BOLD|curses.color_pair(3))
            stdscr.getch(); break

if __name__ == "__main__": curses.wrapper(main)
