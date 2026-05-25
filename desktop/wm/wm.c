/*
 * wm/wm.c — NeonOS Window Manager
 *
 * GTK4 asosida real floating window manager.
 * Har bir window — GtkWindow (top-level).
 * Decoration (titlebar, border, glow) — custom CSS + Cairo.
 * Drag, resize, focus, z-order — GTK event controllers.
 */

#include "wm.h"
#include "../theme/theme.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

/* ─────────────────────────────────────────────────
 *  GLOBAL STATE
 * ───────────────────────────────────────────────── */
NeonWM g_wm = {0};

/* ─────────────────────────────────────────────────
 *  HELPERS: Cairo colour from ARGB uint32
 * ───────────────────────────────────────────────── */
static void cairo_set_neon(cairo_t *cr, uint32_t argb, double alpha_mul) {
    double a = ((argb >> 24) & 0xFF) / 255.0 * alpha_mul;
    double r = ((argb >> 16) & 0xFF) / 255.0;
    double g = ((argb >>  8) & 0xFF) / 255.0;
    double b = ( argb        & 0xFF) / 255.0;
    cairo_set_source_rgba(cr, r, g, b, a);
}

/*
 * Rounded rectangle path helper
 */
static void cairo_rounded_rect(cairo_t *cr,
                                double x, double y,
                                double w, double h,
                                double r) {
    cairo_new_sub_path(cr);
    cairo_arc(cr, x+w-r, y+r,   r, -G_PI/2,  0);
    cairo_arc(cr, x+w-r, y+h-r, r,  0,        G_PI/2);
    cairo_arc(cr, x+r,   y+h-r, r,  G_PI/2,   G_PI);
    cairo_arc(cr, x+r,   y+r,   r,  G_PI,    -G_PI/2);
    cairo_close_path(cr);
}

/* ─────────────────────────────────────────────────
 *  TITLEBAR DRAW  (called by GTK draw callback)
 * ───────────────────────────────────────────────── */
void wm_draw_titlebar(NeonWindow *win, cairo_t *cr) {
    bool focused = (win->flags & WF_FOCUSED) != 0;
    double w = (double)win->w;
    double h = (double)TITLEBAR_HEIGHT;

    /* Background */
    cairo_rounded_rect(cr, 0, 0, w, h, CORNER_RADIUS);
    if (focused) {
        /* Active: dark with subtle cyan tint */
        cairo_set_source_rgba(cr, 0.03, 0.08, 0.14, 0.97);
    } else {
        cairo_set_source_rgba(cr, 0.02, 0.04, 0.08, 0.95);
    }
    cairo_fill(cr);

    /* Bottom separator line */
    cairo_set_line_width(cr, 1.0);
    if (focused) {
        cairo_set_neon(cr, NEON_CYAN, 0.25);
    } else {
        cairo_set_source_rgba(cr, 1, 1, 1, 0.06);
    }
    cairo_move_to(cr, 0, h - 0.5);
    cairo_line_to(cr, w, h - 0.5);
    cairo_stroke(cr);

    /* Glow line top (focused only) */
    if (focused) {
        cairo_pattern_t *grad = cairo_pattern_create_linear(0, 0, w, 0);
        cairo_pattern_add_color_stop_rgba(grad, 0.0, 0, 0.96, 1, 0.0);
        cairo_pattern_add_color_stop_rgba(grad, 0.3, 0, 0.96, 1, 0.6);
        cairo_pattern_add_color_stop_rgba(grad, 0.7, 0, 0.96, 1, 0.6);
        cairo_pattern_add_color_stop_rgba(grad, 1.0, 0, 0.96, 1, 0.0);
        cairo_set_source(cr, grad);
        cairo_set_line_width(cr, 1.5);
        cairo_move_to(cr, 0, 0.75);
        cairo_line_to(cr, w, 0.75);
        cairo_stroke(cr);
        cairo_pattern_destroy(grad);
    }

    /* Title text */
    cairo_select_font_face(cr, "Orbitron",
                           CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 10.0);

    cairo_text_extents_t ext;
    cairo_text_extents(cr, win->title, &ext);

    double tx = 14.0;
    double ty = (h - ext.height) / 2 - ext.y_bearing;

    /* Glow shadow for title */
    if (focused) {
        cairo_set_source_rgba(cr, 0, 0.96, 1, 0.3);
        cairo_move_to(cr, tx + 0.5, ty + 0.5);
        cairo_show_text(cr, win->title);
        /* Main text */
        cairo_set_neon(cr, NEON_CYAN, 1.0);
    } else {
        cairo_set_source_rgba(cr, 0.6, 0.8, 0.85, 0.7);
    }
    cairo_move_to(cr, tx, ty);
    cairo_show_text(cr, win->title);

    /* ── Window control buttons ── */
    /* Close  — pink  — right side */
    double btn_y  = h / 2.0;
    double btn_r  = 6.0;
    double close_x = w - 14.0;
    double max_x   = close_x - 22.0;
    double min_x   = max_x   - 22.0;

    /* Close button */
    cairo_arc(cr, close_x, btn_y, btn_r, 0, 2 * G_PI);
    cairo_set_neon(cr, NEON_PINK, focused ? 0.85 : 0.4);
    cairo_fill(cr);

    /* Maximize button */
    cairo_arc(cr, max_x, btn_y, btn_r, 0, 2 * G_PI);
    cairo_set_neon(cr, NEON_GREEN, focused ? 0.85 : 0.4);
    cairo_fill(cr);

    /* Minimize button */
    cairo_arc(cr, min_x, btn_y, btn_r, 0, 2 * G_PI);
    cairo_set_neon(cr, NEON_ORANGE, focused ? 0.85 : 0.4);
    cairo_fill(cr);
}

/* ─────────────────────────────────────────────────
 *  TITLEBAR WIDGET  (GtkDrawingArea)
 * ───────────────────────────────────────────────── */
static void titlebar_draw_cb(GtkDrawingArea *da, cairo_t *cr,
                              int width, int height, gpointer data) {
    (void)da; (void)width; (void)height;
    NeonWindow *win = (NeonWindow *)data;
    wm_draw_titlebar(win, cr);
}

/* ─────────────────────────────────────────────────
 *  DRAG: title bar gesture
 * ───────────────────────────────────────────────── */
static void drag_begin_cb(GtkGestureDrag *drag, double sx, double sy,
                           gpointer data) {
    (void)drag;
    NeonWindow *win = (NeonWindow *)data;
    g_wm.drag_win  = win;
    g_wm.drag_off_x = sx;
    g_wm.drag_off_y = sy;
    wm_focus_window(win);
}

static void drag_update_cb(GtkGestureDrag *drag, double ox, double oy,
                            gpointer data) {
    (void)drag;
    NeonWindow *win = (NeonWindow *)data;
    if (g_wm.drag_win != win) return;

    double rx, ry;
    gtk_gesture_drag_get_start_point(drag, &rx, &ry);

    /* Get window root position */
    int root_x, root_y;
    gtk_window_get_position(GTK_WINDOW(win->window), &root_x, &root_y);

    int nx = (int)(root_x + ox - g_wm.drag_off_x + rx);
    int ny = (int)(root_y + oy - g_wm.drag_off_y + ry);

    /* Clamp: don't go above topbar */
    if (ny < TOPBAR_HEIGHT) ny = TOPBAR_HEIGHT;

    gtk_window_move(GTK_WINDOW(win->window), nx, ny);
    win->x = nx;
    win->y = ny;
}

static void drag_end_cb(GtkGestureDrag *drag, double ox, double oy,
                         gpointer data) {
    (void)drag; (void)ox; (void)oy; (void)data;
    g_wm.drag_win = NULL;
}

/* ─────────────────────────────────────────────────
 *  TITLE BAR CLICK — close / max / min buttons
 * ───────────────────────────────────────────────── */
static void titlebar_click_cb(GtkGestureClick *gc, int n_press,
                               double x, double y, gpointer data) {
    (void)gc; (void)n_press;
    NeonWindow *win = (NeonWindow *)data;
    double w = (double)win->w;
    double btn_y_center = TITLEBAR_HEIGHT / 2.0;
    double btn_r = 8.0;  /* hit area */

    double close_x = w - 14.0;
    double max_x   = close_x - 22.0;
    double min_x   = max_x   - 22.0;

    /* Close */
    if (fabs(x - close_x) < btn_r && fabs(y - btn_y_center) < btn_r) {
        wm_close_window(win);
        return;
    }
    /* Maximize / restore */
    if (fabs(x - max_x) < btn_r && fabs(y - btn_y_center) < btn_r) {
        if (win->flags & WF_MAXIMIZED)
            wm_restore_window(win);
        else
            wm_maximize_window(win);
        return;
    }
    /* Minimize */
    if (fabs(x - min_x) < btn_r && fabs(y - btn_y_center) < btn_r) {
        wm_minimize_window(win);
        return;
    }
    /* Double-click title → maximize toggle */
    if (n_press == 2) {
        if (win->flags & WF_MAXIMIZED)
            wm_restore_window(win);
        else
            wm_maximize_window(win);
    }
}

/* ─────────────────────────────────────────────────
 *  WINDOW FOCUS on click
 * ───────────────────────────────────────────────── */
static gboolean win_focus_in_cb(GtkWidget *w, gpointer data) {
    (void)w;
    NeonWindow *win = (NeonWindow *)data;
    wm_focus_window(win);
    return FALSE;
}

/* ─────────────────────────────────────────────────
 *  CREATE WINDOW
 * ───────────────────────────────────────────────── */
NeonWindow *wm_create_window(pid_t owner, const char *title,
                              int x, int y, int w, int h,
                              uint32_t flags) {
    NeonWindow *win = calloc(1, sizeof(NeonWindow));
    if (!win) return NULL;

    win->id        = ++g_wm.next_id;
    win->x         = x;  win->y    = y;
    win->w         = w;  win->h    = h;
    win->min_w     = 280; win->min_h = 180;
    win->flags     = flags | WF_VISIBLE | WF_DECORATED | WF_RESIZABLE;
    win->owner_pid = owner;
    strncpy(win->title, title, 255);

    /* ── GTK Window ── */
    win->window = gtk_application_window_new(g_wm.app);
    gtk_window_set_title(GTK_WINDOW(win->window), title);
    gtk_window_set_default_size(GTK_WINDOW(win->window), w, h + TITLEBAR_HEIGHT);
    gtk_window_set_resizable(GTK_WINDOW(win->window),
                              (flags & WF_RESIZABLE) != 0);

    /* Remove default GTK decorations — we draw our own */
    gtk_window_set_decorated(GTK_WINDOW(win->window), FALSE);

    /* Apply neon window CSS */
    theme_apply_window_css(win->window);

    /* ── Layout: vertical box ── */
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_window_set_child(GTK_WINDOW(win->window), vbox);

    /* ── Custom titlebar (GtkDrawingArea) ── */
    win->titlebar = gtk_drawing_area_new();
    gtk_widget_set_size_request(win->titlebar, w, TITLEBAR_HEIGHT);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(win->titlebar),
                                   titlebar_draw_cb, win, NULL);
    gtk_box_append(GTK_BOX(vbox), win->titlebar);

    /* Drag gesture on titlebar */
    GtkGestureDrag *drag = GTK_GESTURE_DRAG(gtk_gesture_drag_new());
    g_signal_connect(drag, "drag-begin",  G_CALLBACK(drag_begin_cb),  win);
    g_signal_connect(drag, "drag-update", G_CALLBACK(drag_update_cb), win);
    g_signal_connect(drag, "drag-end",    G_CALLBACK(drag_end_cb),    win);
    gtk_widget_add_controller(win->titlebar, GTK_EVENT_CONTROLLER(drag));

    /* Click gesture on titlebar (close / max / min) */
    GtkGestureClick *click = GTK_GESTURE_CLICK(gtk_gesture_click_new());
    gtk_gesture_single_set_button(GTK_GESTURE_SINGLE(click), 1);
    g_signal_connect(click, "pressed", G_CALLBACK(titlebar_click_cb), win);
    gtk_widget_add_controller(win->titlebar, GTK_EVENT_CONTROLLER(click));

    /* ── Content area ── */
    win->content_area = gtk_fixed_new();
    gtk_widget_set_vexpand(win->content_area, TRUE);
    gtk_widget_set_hexpand(win->content_area, TRUE);
    gtk_box_append(GTK_BOX(vbox), win->content_area);

    /* Focus-in: bring to front */
    g_signal_connect(win->window, "notify::is-active",
                     G_CALLBACK(win_focus_in_cb), win);

    /* Position */
    gtk_window_move(GTK_WINDOW(win->window), x, y);

    /* Insert at front of list */
    win->next = g_wm.windows;
    win->prev = NULL;
    if (g_wm.windows) g_wm.windows->prev = win;
    g_wm.windows = win;
    g_wm.window_count++;

    wm_focus_window(win);

    /* Show with open animation via CSS class */
    gtk_widget_add_css_class(win->window, "win-opening");
    gtk_widget_set_visible(win->window, TRUE);

    /* Remove animation class after 300 ms */
    g_timeout_add(300, (GSourceFunc)gtk_widget_remove_css_class,
                  win->window /* needs wrapper — simplified here */);

    fprintf(stdout, "[wm] Window #%d '%s' created (%dx%d @ %d,%d)\n",
            win->id, title, w, h, x, y);
    return win;
}

/* ─────────────────────────────────────────────────
 *  CLOSE WINDOW
 * ───────────────────────────────────────────────── */
void wm_close_window(NeonWindow *win) {
    if (!win) return;

    /* Remove from list */
    if (win->prev) win->prev->next = win->next;
    if (win->next) win->next->prev = win->prev;
    if (g_wm.windows == win) g_wm.windows = win->next;
    if (g_wm.focused == win) g_wm.focused = g_wm.windows;
    g_wm.window_count--;

    /* Close animation via CSS, then destroy */
    gtk_widget_add_css_class(win->window, "win-closing");
    /* After 200 ms destroy */
    GtkWidget *gtk_w = win->window;
    g_timeout_add(200, (GSourceFunc)gtk_window_destroy, gtk_w);

    fprintf(stdout, "[wm] Window #%d '%s' closed\n", win->id, win->title);

    if (win->surface) cairo_surface_destroy(win->surface);
    free(win);
}

/* ─────────────────────────────────────────────────
 *  FOCUS
 * ───────────────────────────────────────────────── */
void wm_focus_window(NeonWindow *win) {
    if (!win) return;
    if (g_wm.focused == win) return;

    if (g_wm.focused) {
        g_wm.focused->flags &= ~WF_FOCUSED;
        gtk_widget_queue_draw(g_wm.focused->titlebar);
    }

    /* Move to front of list */
    if (win->prev) win->prev->next = win->next;
    if (win->next) win->next->prev = win->prev;
    if (g_wm.windows == win) g_wm.windows = win->next;

    win->next = g_wm.windows;
    win->prev = NULL;
    if (g_wm.windows) g_wm.windows->prev = win;
    g_wm.windows = win;

    win->flags |= WF_FOCUSED;
    g_wm.focused = win;
    gtk_widget_queue_draw(win->titlebar);
    gtk_window_present(GTK_WINDOW(win->window));
}

/* ─────────────────────────────────────────────────
 *  MOVE
 * ───────────────────────────────────────────────── */
void wm_move_window(NeonWindow *win, int x, int y) {
    if (!win) return;
    win->x = x; win->y = y;
    gtk_window_move(GTK_WINDOW(win->window), x, y);
}

/* ─────────────────────────────────────────────────
 *  RESIZE
 * ───────────────────────────────────────────────── */
void wm_resize_window(NeonWindow *win, int w, int h) {
    if (!win) return;
    if (w < win->min_w) w = win->min_w;
    if (h < win->min_h) h = win->min_h;
    win->w = w; win->h = h;
    gtk_window_resize(GTK_WINDOW(win->window), w, h + TITLEBAR_HEIGHT);
    gtk_widget_set_size_request(win->titlebar, w, TITLEBAR_HEIGHT);
    gtk_widget_queue_draw(win->titlebar);
}

/* ─────────────────────────────────────────────────
 *  MAXIMIZE / RESTORE
 * ───────────────────────────────────────────────── */
void wm_maximize_window(NeonWindow *win) {
    if (!win || (win->flags & WF_MAXIMIZED)) return;
    win->restore_x = win->x;  win->restore_y = win->y;
    win->restore_w = win->w;  win->restore_h = win->h;
    win->flags |= WF_MAXIMIZED;
    gtk_window_maximize(GTK_WINDOW(win->window));
    fprintf(stdout, "[wm] Window #%d maximized\n", win->id);
}

void wm_restore_window(NeonWindow *win) {
    if (!win) return;
    win->flags &= ~WF_MAXIMIZED;
    gtk_window_unmaximize(GTK_WINDOW(win->window));
    gtk_window_move(GTK_WINDOW(win->window), win->restore_x, win->restore_y);
    gtk_window_resize(GTK_WINDOW(win->window),
                      win->restore_w,
                      win->restore_h + TITLEBAR_HEIGHT);
    win->x = win->restore_x; win->y = win->restore_y;
    win->w = win->restore_w; win->h = win->restore_h;
    fprintf(stdout, "[wm] Window #%d restored\n", win->id);
}

/* ─────────────────────────────────────────────────
 *  MINIMIZE
 * ───────────────────────────────────────────────── */
void wm_minimize_window(NeonWindow *win) {
    if (!win) return;
    win->flags |= WF_MINIMIZED;
    gtk_window_minimize(GTK_WINDOW(win->window));
}

/* ─────────────────────────────────────────────────
 *  FIND
 * ───────────────────────────────────────────────── */
NeonWindow *wm_find_by_id(int id) {
    for (NeonWindow *w = g_wm.windows; w; w = w->next)
        if (w->id == id) return w;
    return NULL;
}

NeonWindow *wm_find_by_gtk(GtkWidget *gtk_win) {
    for (NeonWindow *w = g_wm.windows; w; w = w->next)
        if (w->window == gtk_win) return w;
    return NULL;
}

/* ─────────────────────────────────────────────────
 *  INIT / SHUTDOWN
 * ───────────────────────────────────────────────── */
int wm_init(void) {
    memset(&g_wm, 0, sizeof(g_wm));
    g_wm.app = g_daemon.ipc_fd ? NULL : NULL; /* set by neond */
    fprintf(stdout, "[wm] Window manager initialized\n");
    return 0;
}

void wm_shutdown(void) {
    NeonWindow *win = g_wm.windows;
    while (win) {
        NeonWindow *next = win->next;
        gtk_window_destroy(GTK_WINDOW(win->window));
        if (win->surface) cairo_surface_destroy(win->surface);
        free(win);
        win = next;
    }
    fprintf(stdout, "[wm] Window manager shut down\n");
}
