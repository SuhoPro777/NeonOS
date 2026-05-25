/*
 * compositor/compositor.c — NeonOS Desktop Renderer
 *
 * Desktop background window (fullscreen, always at bottom).
 * Vazifasi:
 *  - Animated neon grid (Cairo)
 *  - Radial gradient glow corners
 *  - "NeonOS" watermark
 *  - Desktop file icons (drag & drop support)
 *
 * ESLATMA: Bu GTK4 asosidagi desktop renderer.
 * Haqiqiy compositor (oyna pixel bufferlarini birlashtirish)
 * Wayland compositor protokoli (wlroots/KWin) talab qiladi.
 * Blur/glass effektlari CSS backdrop-filter orqali ishlaydi.
 */

#include "compositor.h"
#include "../neon_desktop.h"
#include "../wm/wm.h"
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <gtk/gtk.h>
#include <cairo/cairo.h>

/* ─────────────────────────────────────────────────
 *  STATE
 * ───────────────────────────────────────────────── */
static struct {
    GtkApplication *app;
    GtkWidget      *win;
    GtkWidget      *draw;
    int             screen_w;
    int             screen_h;
    guint           anim_timer;
    double          anim_phase;  /* 0..2π */
} C = {0};

/* ─────────────────────────────────────────────────
 *  DRAW CALLBACK
 * ───────────────────────────────────────────────── */
static void desktop_draw(GtkDrawingArea *da, cairo_t *cr,
                          int w, int h, gpointer data) {
    (void)da; (void)data;

    /* ── Deep background ── */
    cairo_set_source_rgb(cr, 0.008, 0.016, 0.031);
    cairo_rectangle(cr, 0, 0, w, h);
    cairo_fill(cr);

    /* ── Animated grid ── */
    double grid_alpha = 0.03 + 0.02 * sin(C.anim_phase);
    cairo_set_source_rgba(cr, 0, 0.96, 1, grid_alpha);
    cairo_set_line_width(cr, 0.5);

    const int GRID = 48;
    for (int x = 0; x < w; x += GRID) {
        cairo_move_to(cr, x, 0);
        cairo_line_to(cr, x, h);
        cairo_stroke(cr);
    }
    for (int y = 0; y < h; y += GRID) {
        cairo_move_to(cr, 0, y);
        cairo_line_to(cr, w, y);
        cairo_stroke(cr);
    }

    /* ── Radial glow: bottom-left (cyan) ── */
    {
        cairo_pattern_t *g = cairo_pattern_create_radial(
            w * 0.15, h * 0.85, 0,
            w * 0.15, h * 0.85, w * 0.45);
        double a = 0.04 + 0.02 * sin(C.anim_phase * 0.7);
        cairo_pattern_add_color_stop_rgba(g, 0.0, 0, 0.96, 1, a);
        cairo_pattern_add_color_stop_rgba(g, 1.0, 0, 0.96, 1, 0);
        cairo_set_source(cr, g);
        cairo_rectangle(cr, 0, 0, w, h);
        cairo_fill(cr);
        cairo_pattern_destroy(g);
    }

    /* ── Radial glow: top-right (purple) ── */
    {
        cairo_pattern_t *g = cairo_pattern_create_radial(
            w * 0.85, h * 0.15, 0,
            w * 0.85, h * 0.15, w * 0.4);
        double a = 0.04 + 0.02 * cos(C.anim_phase * 0.5);
        cairo_pattern_add_color_stop_rgba(g, 0.0, 0.75, 0, 1, a);
        cairo_pattern_add_color_stop_rgba(g, 1.0, 0.75, 0, 1, 0);
        cairo_set_source(cr, g);
        cairo_rectangle(cr, 0, 0, w, h);
        cairo_fill(cr);
        cairo_pattern_destroy(g);
    }

    /* ── Radial glow: center (green, very faint) ── */
    {
        cairo_pattern_t *g = cairo_pattern_create_radial(
            w * 0.5, h * 0.5, 0,
            w * 0.5, h * 0.5, w * 0.35);
        double a = 0.015 + 0.01 * sin(C.anim_phase * 1.3);
        cairo_pattern_add_color_stop_rgba(g, 0.0, 0.22, 1, 0.08, a);
        cairo_pattern_add_color_stop_rgba(g, 1.0, 0.22, 1, 0.08, 0);
        cairo_set_source(cr, g);
        cairo_rectangle(cr, 0, 0, w, h);
        cairo_fill(cr);
        cairo_pattern_destroy(g);
    }

    /* ── Scanning horizontal line ── */
    {
        double scan_y = fmod(C.anim_phase / (2 * G_PI), 1.0) * h;
        cairo_pattern_t *sg = cairo_pattern_create_linear(0, scan_y - 2, 0, scan_y + 2);
        cairo_pattern_add_color_stop_rgba(sg, 0.0, 0, 0.96, 1, 0);
        cairo_pattern_add_color_stop_rgba(sg, 0.5, 0, 0.96, 1, 0.06);
        cairo_pattern_add_color_stop_rgba(sg, 1.0, 0, 0.96, 1, 0);
        cairo_set_source(cr, sg);
        cairo_rectangle(cr, 0, scan_y - 2, w, 4);
        cairo_fill(cr);
        cairo_pattern_destroy(sg);
    }

    /* ── Version watermark ── */
    {
        cairo_select_font_face(cr, "Orbitron",
                               CAIRO_FONT_SLANT_NORMAL,
                               CAIRO_FONT_WEIGHT_BOLD);
        cairo_set_font_size(cr, 11.0);
        const char *wmark = "NEONOS .0  —  BUILD 2025";
        cairo_text_extents_t ext;
        cairo_text_extents(cr, wmark, &ext);
        cairo_set_source_rgba(cr, 0, 0.96, 1, 0.10);
        cairo_move_to(cr,
            w/2.0 - ext.width/2.0 - ext.x_bearing,
            h - 18.0);
        cairo_show_text(cr, wmark);
    }
}

/* ─────────────────────────────────────────────────
 *  ANIMATION TICK  (30 fps)
 * ───────────────────────────────────────────────── */
static gboolean anim_tick(gpointer data) {
    (void)data;
    C.anim_phase += 0.025;
    if (C.anim_phase > 2 * G_PI * 10) C.anim_phase = 0;
    if (C.draw) gtk_widget_queue_draw(C.draw);
    return G_SOURCE_CONTINUE;
}

/* ─────────────────────────────────────────────────
 *  INIT
 * ───────────────────────────────────────────────── */
int compositor_init(GtkApplication *app) {
    C.app = app;

    GdkDisplay  *dsp  = gdk_display_get_default();
    GListModel  *mons = gdk_display_get_monitors(dsp);
    GdkMonitor  *mon  = GDK_MONITOR(g_list_model_get_item(mons, 0));
    GdkRectangle geom;
    gdk_monitor_get_geometry(mon, &geom);
    C.screen_w = geom.width;
    C.screen_h = geom.height;

    /* Desktop background window (always bottom) */
    C.win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(C.win), FALSE);
    gtk_window_set_deletable(GTK_WINDOW(C.win), FALSE);
    gtk_window_set_resizable(GTK_WINDOW(C.win), FALSE);
    gtk_widget_add_css_class(C.win, "compositor-win");
    gtk_window_set_default_size(GTK_WINDOW(C.win), C.screen_w, C.screen_h);

    C.draw = gtk_drawing_area_new();
    gtk_widget_set_hexpand(C.draw, TRUE);
    gtk_widget_set_vexpand(C.draw, TRUE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(C.draw),
                                   desktop_draw, NULL, NULL);
    gtk_window_set_child(GTK_WINDOW(C.win), C.draw);

    gtk_window_move(GTK_WINDOW(C.win), 0, 0);
    gtk_widget_set_visible(C.win, TRUE);

    /* Lower this window below all others */
    /* On X11: XLowerWindow; on Wayland: layer-shell protocol */
    /* GTK4 fallback: just present it first so others stack above */

    /* Animation ~30 fps */
    C.anim_timer = g_timeout_add(33, anim_tick, NULL);

    fprintf(stdout, "[compositor] Initialized (%dx%d)\n",
            C.screen_w, C.screen_h);
    return 0;
}

void compositor_shutdown(void) {
    if (C.anim_timer) g_source_remove(C.anim_timer);
    if (C.win) gtk_window_destroy(GTK_WINDOW(C.win));
    fprintf(stdout, "[compositor] Shut down\n");
}
