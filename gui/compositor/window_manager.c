/*
 * NeonOS Window Manager (NeonWM)
 * Compositor with hardware acceleration support
 * Features: floating, tiling, stacking window management
 */

#include "window_manager.h"
#include "renderer.h"
#include "../../kernel/memory/heap.h"

#define MAX_WINDOWS     256
#define TITLE_BAR_H     28
#define BORDER_W        2
#define TASKBAR_H       40

/* Window flags */
#define WF_VISIBLE      (1 << 0)
#define WF_FOCUSED      (1 << 1)
#define WF_MAXIMIZED    (1 << 2)
#define WF_MINIMIZED    (1 << 3)
#define WF_FULLSCREEN   (1 << 4)
#define WF_RESIZABLE    (1 << 5)
#define WF_DRAGGING     (1 << 6)
#define WF_DECORATED    (1 << 7)

typedef struct {
    uint8_t r, g, b, a;
} Color;

typedef struct Window {
    int      id;
    int      x, y;
    int      width, height;
    int      min_w, min_h;
    char     title[256];
    uint32_t flags;
    uint32_t *framebuffer;
    size_t   fb_size;
    pid_t    owner_pid;
    struct Window *next;
    struct Window *prev;
    /* Rendering */
    bool     dirty;
    int      z_order;
} Window;

typedef struct {
    int      screen_w;
    int      screen_h;
    uint32_t *backbuffer;
    uint32_t *frontbuffer;
    Window   *windows;       /* Linked list, front to back */
    Window   *focused;
    int      window_count;
    /* Drag state */
    Window   *drag_window;
    int      drag_offset_x;
    int      drag_offset_y;
    /* Theme */
    Color    title_active_bg;
    Color    title_inactive_bg;
    Color    title_text;
    Color    border_active;
    Color    border_inactive;
    Color    desktop_bg;
    Color    taskbar_bg;
} WM;

static WM wm = {0};

/* NeonOS default theme - dark neon */
static void wm_apply_theme(void) {
    wm.title_active_bg   = (Color){0x1a, 0x1a, 0x2e, 0xFF};
    wm.title_inactive_bg = (Color){0x0f, 0x0f, 0x1a, 0xFF};
    wm.title_text        = (Color){0x00, 0xFF, 0xFF, 0xFF};  /* Neon cyan */
    wm.border_active     = (Color){0x00, 0xFF, 0xFF, 0xFF};
    wm.border_inactive   = (Color){0x30, 0x30, 0x50, 0xFF};
    wm.desktop_bg        = (Color){0x05, 0x05, 0x10, 0xFF};
    wm.taskbar_bg        = (Color){0x0a, 0x0a, 0x20, 0xE0};
}

/*
 * wm_init - Initialize window manager
 */
int wm_init(int screen_w, int screen_h, uint32_t *framebuffer) {
    wm.screen_w = screen_w;
    wm.screen_h = screen_h;
    wm.frontbuffer = framebuffer;
    wm.backbuffer  = kmalloc(screen_w * screen_h * 4);
    if (!wm.backbuffer) return -1;

    wm_apply_theme();
    memset(wm.backbuffer, 0x05, screen_w * screen_h * 4);

    /* Draw desktop background */
    draw_desktop_bg();

    /* Draw taskbar */
    draw_taskbar();

    return 0;
}

/*
 * wm_create_window - Create a new window
 */
Window *wm_create_window(pid_t owner, const char *title,
                          int x, int y, int w, int h, uint32_t flags) {
    if (wm.window_count >= MAX_WINDOWS) return NULL;

    Window *win = kmalloc(sizeof(Window));
    if (!win) return NULL;

    win->id        = ++wm.window_count;
    win->x         = x; win->y = y;
    win->width     = w; win->height = h;
    win->min_w     = 120; win->min_h = 80;
    win->flags     = flags | WF_VISIBLE | WF_DECORATED;
    win->owner_pid = owner;
    win->dirty     = true;
    win->z_order   = wm.window_count;
    strncpy(win->title, title, 255);

    /* Allocate framebuffer */
    win->fb_size   = w * h * 4;
    win->framebuffer = kmalloc(win->fb_size);
    if (!win->framebuffer) { kfree(win); return NULL; }

    /* Clear to dark background */
    for (int i = 0; i < w * h; i++) {
        win->framebuffer[i] = 0xFF1a1a2e;
    }

    /* Insert at front of list (top of z-order) */
    win->next = wm.windows;
    win->prev = NULL;
    if (wm.windows) wm.windows->prev = win;
    wm.windows = win;

    wm_focus_window(win);
    wm_composite();

    return win;
}

/*
 * wm_focus_window - Bring window to front and focus it
 */
void wm_focus_window(Window *win) {
    if (wm.focused) wm.focused->flags &= ~WF_FOCUSED;

    /* Remove from list */
    if (win->prev) win->prev->next = win->next;
    if (win->next) win->next->prev = win->prev;
    if (wm.windows == win) wm.windows = win->next;

    /* Insert at front */
    win->next = wm.windows;
    win->prev = NULL;
    if (wm.windows) wm.windows->prev = win;
    wm.windows = win;

    win->flags |= WF_FOCUSED;
    wm.focused = win;
    win->dirty = true;
    send_focus_event(win);
}

/*
 * draw_window_decorations - Draw title bar and borders
 */
static void draw_window_decorations(Window *win) {
    bool focused = (win->flags & WF_FOCUSED) != 0;
    Color bg  = focused ? wm.title_active_bg : wm.title_inactive_bg;
    Color bdr = focused ? wm.border_active   : wm.border_inactive;

    int wx = win->x, wy = win->y;
    int ww = win->width, wh = win->height;

    /* Draw borders */
    draw_rect_outline(wx - BORDER_W, wy - TITLE_BAR_H - BORDER_W,
                      ww + BORDER_W*2, wh + TITLE_BAR_H + BORDER_W*2,
                      BORDER_W, color_to_u32(bdr));

    /* Draw title bar */
    draw_filled_rect(wx, wy - TITLE_BAR_H, ww, TITLE_BAR_H,
                     color_to_u32(bg));

    /* Draw title text */
    draw_text(wx + 10, wy - TITLE_BAR_H + 7, win->title,
              color_to_u32(wm.title_text), FONT_SANS_13);

    /* Draw window control buttons */
    int btn_y = wy - TITLE_BAR_H + TITLE_BAR_H/2 - 7;
    int btn_x = wx + ww - 15;

    /* Close button (red) */
    draw_circle(btn_x, btn_y, 7, 0xFFFF3333);
    draw_text(btn_x - 4, btn_y - 5, "✕", 0xFFFFFFFF, FONT_SANS_10);

    /* Maximize button (yellow) */
    btn_x -= 22;
    draw_circle(btn_x, btn_y, 7, 0xFFFFCC33);
    draw_text(btn_x - 4, btn_y - 5, "□", 0xFF333333, FONT_SANS_10);

    /* Minimize button (green) */
    btn_x -= 22;
    draw_circle(btn_x, btn_y, 7, 0xFF33FF33);
    draw_text(btn_x - 4, btn_y - 5, "─", 0xFF333333, FONT_SANS_10);
}

/*
 * wm_composite - Composite all windows to framebuffer
 */
void wm_composite(void) {
    /* Start with desktop */
    draw_desktop_bg();

    /* Draw windows back to front */
    Window *win = NULL;
    /* Find last window in list */
    for (Window *w = wm.windows; w; w = w->next) win = w;

    /* Draw from back to front */
    while (win) {
        if (win->flags & WF_VISIBLE) {
            if (!(win->flags & WF_MINIMIZED)) {
                if (win->flags & WF_DECORATED) {
                    draw_window_decorations(win);
                }
                /* Blit window framebuffer */
                blit_framebuffer(win->framebuffer,
                                  win->x, win->y,
                                  win->width, win->height);
            }
        }
        win = win->prev;
    }

    /* Draw taskbar on top */
    draw_taskbar();

    /* Present backbuffer to screen */
    memcpy(wm.frontbuffer, wm.backbuffer,
           wm.screen_w * wm.screen_h * 4);
}

/*
 * wm_handle_mouse - Handle mouse events
 */
void wm_handle_mouse(int x, int y, uint8_t buttons) {
    static int last_x = 0, last_y = 0;
    static uint8_t last_buttons = 0;

    bool clicked = (buttons & 1) && !(last_buttons & 1);
    bool released = !(buttons & 1) && (last_buttons & 1);

    if (released && wm.drag_window) {
        wm.drag_window->flags &= ~WF_DRAGGING;
        wm.drag_window = NULL;
    }

    if (wm.drag_window && (buttons & 1)) {
        wm.drag_window->x = x - wm.drag_offset_x;
        wm.drag_window->y = y - wm.drag_offset_y;
        /* Prevent dragging off-screen */
        if (wm.drag_window->x < 0) wm.drag_window->x = 0;
        if (wm.drag_window->y < TITLE_BAR_H)
            wm.drag_window->y = TITLE_BAR_H;
        wm_composite();
        goto update;
    }

    if (clicked) {
        /* Find window under cursor */
        for (Window *win = wm.windows; win; win = win->next) {
            if (!(win->flags & WF_VISIBLE)) continue;
            /* Check title bar */
            if (x >= win->x && x < win->x + win->width &&
                y >= win->y - TITLE_BAR_H && y < win->y) {
                wm_focus_window(win);
                /* Check close button */
                if (x >= win->x + win->width - 22 && x < win->x + win->width - 8) {
                    wm_close_window(win);
                    goto update;
                }
                /* Start dragging */
                wm.drag_window = win;
                wm.drag_offset_x = x - win->x;
                wm.drag_offset_y = y - win->y + TITLE_BAR_H;
                win->flags |= WF_DRAGGING;
                break;
            }
            /* Check window body */
            if (x >= win->x && x < win->x + win->width &&
                y >= win->y && y < win->y + win->height) {
                wm_focus_window(win);
                send_mouse_event(win, x - win->x, y - win->y, buttons);
                break;
            }
        }
    }

update:
    last_x = x; last_y = y; last_buttons = buttons;
}
