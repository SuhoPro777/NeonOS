/*
 * wm/wm.h — NeonOS Window Manager API
 */

#ifndef NEON_WM_H
#define NEON_WM_H

#include "../neon_desktop.h"
#include <gtk/gtk.h>
#include <cairo/cairo.h>

/* ─────────────────────────────────────────────────
 *  WINDOW STRUCT
 * ───────────────────────────────────────────────── */
typedef struct NeonWindow {
    int      id;
    int      x, y;
    int      w, h;
    int      restore_x, restore_y;  /* before maximize */
    int      restore_w, restore_h;
    int      min_w, min_h;
    char     title[256];
    uint32_t flags;
    int      z_order;
    pid_t    owner_pid;

    /* GTK widgets */
    GtkWidget   *window;        /* GtkWindow (top-level) */
    GtkWidget   *titlebar;      /* custom header bar widget */
    GtkWidget   *content_area;  /* GtkFixed inside window  */

    /* Cairo surface for client drawing */
    cairo_surface_t *surface;

    /* Linked list */
    struct NeonWindow *next;
    struct NeonWindow *prev;
} NeonWindow;

/* ─────────────────────────────────────────────────
 *  WM STATE
 * ───────────────────────────────────────────────── */
typedef struct {
    GtkApplication *app;
    NeonWindow     *windows;        /* front → back */
    NeonWindow     *focused;
    int             window_count;
    int             next_id;

    /* Drag state */
    NeonWindow     *drag_win;
    double          drag_off_x;
    double          drag_off_y;

    /* Resize state */
    NeonWindow     *resize_win;
    int             resize_start_w;
    int             resize_start_h;
    double          resize_start_mx;
    double          resize_start_my;
} NeonWM;

extern NeonWM g_wm;

/* ─────────────────────────────────────────────────
 *  PUBLIC API
 * ───────────────────────────────────────────────── */
int         wm_init(void);
void        wm_shutdown(void);

NeonWindow *wm_create_window(pid_t owner, const char *title,
                              int x, int y, int w, int h,
                              uint32_t flags);
void        wm_close_window(NeonWindow *win);
void        wm_focus_window(NeonWindow *win);
void        wm_move_window(NeonWindow *win, int x, int y);
void        wm_resize_window(NeonWindow *win, int w, int h);
void        wm_maximize_window(NeonWindow *win);
void        wm_restore_window(NeonWindow *win);
void        wm_minimize_window(NeonWindow *win);

NeonWindow *wm_find_by_id(int id);
NeonWindow *wm_find_by_gtk(GtkWidget *gtk_win);

/* Draw decorations on a Cairo context */
void        wm_draw_titlebar(NeonWindow *win, cairo_t *cr);

#endif /* NEON_WM_H */
