/*
 * panel/panel.c — NeonOS Top Bar + Bottom Dock
 *
 * Top bar:   logo · app buttons · search · status · clock · power
 * Bottom dock: pinned apps + system buttons
 *
 * Ikkalasi ham GtkWindow (type=POPUP, always-on-top, no-decoration).
 * Cairo orqali neon stil chiziladi.
 */

#include "panel.h"
#include "../neon_desktop.h"
#include "../wm/wm.h"
#include "../launcher/launcher.h"
#include "../power/power.h"
#include "../theme/theme.h"
#include "../widgets/sysmon.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <gtk/gtk.h>
#include <cairo/cairo.h>

/* ─────────────────────────────────────────────────
 *  PANEL STATE
 * ───────────────────────────────────────────────── */
static struct {
    GtkApplication *app;

    /* Top bar */
    GtkWidget *topbar_win;
    GtkWidget *topbar_draw;
    GtkWidget *search_entry;
    GtkWidget *clock_label;
    GtkWidget *bat_label;
    GtkWidget *net_label;
    GtkWidget *sec_label;

    /* Bottom dock */
    GtkWidget *dock_win;
    GtkWidget *dock_box;

    /* Screen geometry */
    int screen_w;
    int screen_h;

    /* Cached clock string */
    char clock_str[16];
} P = {0};

/* ─────────────────────────────────────────────────
 *  TOPBAR BACKGROUND DRAW
 * ───────────────────────────────────────────────── */
static void topbar_draw_cb(GtkDrawingArea *da, cairo_t *cr,
                            int width, int height, gpointer data) {
    (void)da; (void)data;

    /* Dark panel background */
    cairo_set_source_rgba(cr, 0.008, 0.016, 0.031, 0.97);
    cairo_rectangle(cr, 0, 0, width, height);
    cairo_fill(cr);

    /* Bottom border glow line */
    cairo_pattern_t *grad = cairo_pattern_create_linear(0, 0, width, 0);
    cairo_pattern_add_color_stop_rgba(grad, 0.0,  0, 0.96, 1, 0.0);
    cairo_pattern_add_color_stop_rgba(grad, 0.15, 0, 0.96, 1, 0.35);
    cairo_pattern_add_color_stop_rgba(grad, 0.5,  0, 0.96, 1, 0.5);
    cairo_pattern_add_color_stop_rgba(grad, 0.85, 0, 0.96, 1, 0.35);
    cairo_pattern_add_color_stop_rgba(grad, 1.0,  0, 0.96, 1, 0.0);
    cairo_set_source(cr, grad);
    cairo_set_line_width(cr, 1.0);
    cairo_move_to(cr, 0, height - 0.5);
    cairo_line_to(cr, width, height - 0.5);
    cairo_stroke(cr);
    cairo_pattern_destroy(grad);

    /* Subtle grid overlay */
    cairo_set_source_rgba(cr, 0, 0.96, 1, 0.025);
    cairo_set_line_width(cr, 0.5);
    for (int x = 0; x < width; x += 48) {
        cairo_move_to(cr, x, 0);
        cairo_line_to(cr, x, height);
        cairo_stroke(cr);
    }
}

/* ─────────────────────────────────────────────────
 *  DOCK BACKGROUND DRAW
 * ───────────────────────────────────────────────── */
static void dock_draw_cb(GtkDrawingArea *da, cairo_t *cr,
                          int width, int height, gpointer data) {
    (void)da; (void)data;

    cairo_set_source_rgba(cr, 0.008, 0.016, 0.031, 0.97);
    cairo_rectangle(cr, 0, 0, width, height);
    cairo_fill(cr);

    /* Top border glow */
    cairo_pattern_t *grad = cairo_pattern_create_linear(0, 0, width, 0);
    cairo_pattern_add_color_stop_rgba(grad, 0.0,  0, 0.96, 1, 0.0);
    cairo_pattern_add_color_stop_rgba(grad, 0.2,  0, 0.96, 1, 0.3);
    cairo_pattern_add_color_stop_rgba(grad, 0.8,  0, 0.96, 1, 0.3);
    cairo_pattern_add_color_stop_rgba(grad, 1.0,  0, 0.96, 1, 0.0);
    cairo_set_source(cr, grad);
    cairo_set_line_width(cr, 1.0);
    cairo_move_to(cr, 0, 0.5);
    cairo_line_to(cr, width, 0.5);
    cairo_stroke(cr);
    cairo_pattern_destroy(grad);
}

/* ─────────────────────────────────────────────────
 *  CLOCK TICK  (called every second via g_timeout)
 * ───────────────────────────────────────────────── */
static gboolean clock_tick(gpointer data) {
    (void)data;
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    snprintf(P.clock_str, sizeof(P.clock_str),
             "%02d:%02d:%02d", t->tm_hour, t->tm_min, t->tm_sec);

    if (P.clock_label) {
        gtk_label_set_text(GTK_LABEL(P.clock_label), P.clock_str);
    }
    return G_SOURCE_CONTINUE;
}

/* ─────────────────────────────────────────────────
 *  STATUS REFRESH  (called by metrics thread)
 * ───────────────────────────────────────────────── */
void panel_refresh_status(void) {
    if (!P.bat_label) return;

    char buf[32];

    /* Battery */
    snprintf(buf, sizeof(buf), "🔋 %u%%", g_daemon.metrics.bat_pct);
    gtk_label_set_text(GTK_LABEL(P.bat_label), buf);

    /* Security */
    SecurityLevel lvl = g_daemon.security.level;
    const char *sec_str = (lvl == SEC_SAFE)    ? "🟢 SECURE" :
                          (lvl == SEC_WARNING)  ? "🟡 WARN"   : "🔴 ALERT";
    gtk_label_set_text(GTK_LABEL(P.sec_label), sec_str);
}

/* ─────────────────────────────────────────────────
 *  SEARCH: Enter key
 * ───────────────────────────────────────────────── */
static void search_activate_cb(GtkEntry *entry, gpointer data) {
    (void)data;
    const char *query = gtk_editable_get_text(GTK_EDITABLE(entry));
    if (!query || !*query) return;
    fprintf(stdout, "[panel] Search: %s\n", query);
    launcher_search(query);
    gtk_editable_set_text(GTK_EDITABLE(entry), "");
}

/* ─────────────────────────────────────────────────
 *  DOCK BUTTON helpers
 * ───────────────────────────────────────────────── */
typedef struct { const char *label; const char *icon; void (*cb)(void); } DockApp;

static void dock_btn_hover_in(GtkWidget *w, gpointer data) {
    (void)data;
    gtk_widget_add_css_class(w, "dock-item-hover");
}
static void dock_btn_hover_out(GtkWidget *w, gpointer data) {
    (void)data;
    gtk_widget_remove_css_class(w, "dock-item-hover");
}

static GtkWidget *make_dock_button(const char *icon, const char *label,
                                   GCallback clicked_cb, gpointer data) {
    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_add_css_class(vbox, "dock-item");
    gtk_widget_set_size_request(vbox, 60, BOTTOMDOCK_HEIGHT - 8);

    GtkWidget *ico_lbl = gtk_label_new(icon);
    gtk_widget_add_css_class(ico_lbl, "dock-icon");
    gtk_box_append(GTK_BOX(vbox), ico_lbl);

    GtkWidget *txt_lbl = gtk_label_new(label);
    gtk_widget_add_css_class(txt_lbl, "dock-label");
    gtk_box_append(GTK_BOX(vbox), txt_lbl);

    /* Click gesture */
    GtkGestureClick *gc = GTK_GESTURE_CLICK(gtk_gesture_click_new());
    g_signal_connect(gc, "pressed", clicked_cb, data);
    gtk_widget_add_controller(vbox, GTK_EVENT_CONTROLLER(gc));

    /* Hover */
    GtkEventController *motion = gtk_event_controller_motion_new();
    g_signal_connect_swapped(motion, "enter", G_CALLBACK(dock_btn_hover_in), vbox);
    g_signal_connect_swapped(motion, "leave", G_CALLBACK(dock_btn_hover_out), vbox);
    gtk_widget_add_controller(vbox, motion);

    return vbox;
}

/* ─────────────────────────────────────────────────
 *  DOCK BUTTON CALLBACKS
 * ───────────────────────────────────────────────── */
static void cb_open_browser(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    wm_create_window(0, "NEONBROWSER", 200, 80, 900, 600, WF_RESIZABLE);
}
static void cb_open_files(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    wm_create_window(0, "NEONFILES", 180, 100, 720, 480, WF_RESIZABLE);
}
static void cb_open_terminal(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    wm_create_window(0, "NEONSHELL", 100, 120, 680, 400, WF_RESIZABLE);
}
static void cb_open_security(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    wm_create_window(0, "SECURITY CENTER", 300, 80, 600, 500, WF_RESIZABLE);
}
static void cb_open_settings(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    wm_create_window(0, "SETTINGS", 350, 100, 640, 480, WF_RESIZABLE);
}
static void cb_power(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    power_show_menu();
}
static void cb_launcher(GtkGestureClick *g, int n, double x, double y, gpointer d) {
    (void)g;(void)n;(void)x;(void)y;(void)d;
    launcher_toggle();
}

/* ─────────────────────────────────────────────────
 *  BUILD TOP BAR
 * ───────────────────────────────────────────────── */
static void build_topbar(void) {
    /* Overlay: background draw + widgets on top */
    GtkWidget *overlay = gtk_overlay_new();
    gtk_window_set_child(GTK_WINDOW(P.topbar_win), overlay);

    /* Background drawing area */
    P.topbar_draw = gtk_drawing_area_new();
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(P.topbar_draw),
                                   topbar_draw_cb, NULL, NULL);
    gtk_overlay_set_child(GTK_OVERLAY(overlay), P.topbar_draw);

    /* Content HBox over the background */
    GtkWidget *hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_widget_set_margin_start(hbox, 10);
    gtk_widget_set_margin_end(hbox, 10);
    gtk_widget_set_valign(hbox, GTK_ALIGN_CENTER);
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), hbox);

    /* Logo */
    GtkWidget *logo = gtk_label_new("⚡ NEO");
    gtk_widget_add_css_class(logo, "tb-logo");
    gtk_box_append(GTK_BOX(hbox), logo);

    /* Separator */
    GtkWidget *sep1 = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep1, "tb-sep");
    gtk_box_append(GTK_BOX(hbox), sep1);

    /* App quick-launch buttons */
    const char *quick_btns[][2] = {
        {"📁 Files",    "NEONFILES"},
        {"🌐 Net",      "NEONBROWSER"},
        {"🛡 Security", "SECURITY CENTER"},
    };
    for (int i = 0; i < 3; i++) {
        GtkWidget *btn = gtk_button_new_with_label(quick_btns[i][0]);
        gtk_widget_add_css_class(btn, "tb-btn");
        gtk_box_append(GTK_BOX(hbox), btn);
    }

    /* Search entry */
    P.search_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(P.search_entry),
                                   "🔍  Search apps, files, settings...");
    gtk_widget_add_css_class(P.search_entry, "tb-search");
    gtk_widget_set_hexpand(P.search_entry, TRUE);
    gtk_widget_set_size_request(P.search_entry, 100, 26);
    g_signal_connect(P.search_entry, "activate",
                     G_CALLBACK(search_activate_cb), NULL);
    gtk_box_append(GTK_BOX(hbox), P.search_entry);

    /* ── Right side status ── */
    GtkWidget *right = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_widget_set_halign(right, GTK_ALIGN_END);
    gtk_box_append(GTK_BOX(hbox), right);

    P.sec_label = gtk_label_new("🟢 SECURE");
    gtk_widget_add_css_class(P.sec_label, "tb-status");
    gtk_box_append(GTK_BOX(right), P.sec_label);

    GtkWidget *sep2 = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep2, "tb-sep");
    gtk_box_append(GTK_BOX(right), sep2);

    GtkWidget *net_lbl = gtk_label_new("🌐 neon-5g");
    gtk_widget_add_css_class(net_lbl, "tb-status");
    gtk_box_append(GTK_BOX(right), net_lbl);

    GtkWidget *sep3 = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep3, "tb-sep");
    gtk_box_append(GTK_BOX(right), sep3);

    P.bat_label = gtk_label_new("🔋 100%");
    gtk_widget_add_css_class(P.bat_label, "tb-status");
    gtk_box_append(GTK_BOX(right), P.bat_label);

    GtkWidget *sep4 = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep4, "tb-sep");
    gtk_box_append(GTK_BOX(right), sep4);

    /* Clock */
    P.clock_label = gtk_label_new("00:00:00");
    gtk_widget_add_css_class(P.clock_label, "tb-clock");
    gtk_box_append(GTK_BOX(right), P.clock_label);

    GtkWidget *sep5 = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep5, "tb-sep");
    gtk_box_append(GTK_BOX(right), sep5);

    /* Power button */
    GtkWidget *pow_btn = gtk_button_new_with_label("⏻ Power");
    gtk_widget_add_css_class(pow_btn, "power-btn");
    g_signal_connect_swapped(pow_btn, "clicked",
                              G_CALLBACK(power_show_menu), NULL);
    gtk_box_append(GTK_BOX(right), pow_btn);
}

/* ─────────────────────────────────────────────────
 *  BUILD BOTTOM DOCK
 * ───────────────────────────────────────────────── */
static void build_dock(void) {
    GtkWidget *overlay = gtk_overlay_new();
    gtk_window_set_child(GTK_WINDOW(P.dock_win), overlay);

    /* Background */
    GtkWidget *bg = gtk_drawing_area_new();
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(bg),
                                   dock_draw_cb, NULL, NULL);
    gtk_overlay_set_child(GTK_OVERLAY(overlay), bg);

    /* Dock HBox */
    GtkWidget *hbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);
    gtk_widget_set_halign(hbox, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(hbox, GTK_ALIGN_CENTER);
    gtk_widget_add_css_class(hbox, "dock-box");
    gtk_overlay_add_overlay(GTK_OVERLAY(overlay), hbox);

    /* Pinned apps */
    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("🌐","BROWSER",  G_CALLBACK(cb_open_browser),  NULL));
    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("📁","FILES",    G_CALLBACK(cb_open_files),    NULL));
    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("🛡","SECURE",   G_CALLBACK(cb_open_security), NULL));
    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("🖥","TERMINAL", G_CALLBACK(cb_open_terminal), NULL));

    /* Separator */
    GtkWidget *sep = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep, "dock-sep");
    gtk_widget_set_size_request(sep, 1, 36);
    gtk_box_append(GTK_BOX(hbox), sep);

    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("⚙","SETTINGS",  G_CALLBACK(cb_open_settings), NULL));
    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("☰","LAUNCHER",  G_CALLBACK(cb_launcher),      NULL));

    GtkWidget *sep2 = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_widget_add_css_class(sep2, "dock-sep");
    gtk_widget_set_size_request(sep2, 1, 36);
    gtk_box_append(GTK_BOX(hbox), sep2);

    gtk_box_append(GTK_BOX(hbox),
        make_dock_button("⏻","POWER",     G_CALLBACK(cb_power),         NULL));
}

/* ─────────────────────────────────────────────────
 *  PANEL INIT
 * ───────────────────────────────────────────────── */
int panel_init(GtkApplication *app) {
    P.app = app;

    /* Get screen size */
    GdkDisplay *display = gdk_display_get_default();
    GListModel *monitors = gdk_display_get_monitors(display);
    GdkMonitor *mon = GDK_MONITOR(g_list_model_get_item(monitors, 0));
    GdkRectangle geom;
    gdk_monitor_get_geometry(mon, &geom);
    P.screen_w = geom.width;
    P.screen_h = geom.height;

    /* ── Top bar window ── */
    P.topbar_win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(P.topbar_win), FALSE);
    gtk_window_set_deletable(GTK_WINDOW(P.topbar_win), FALSE);
    gtk_window_set_resizable(GTK_WINDOW(P.topbar_win), FALSE);
    gtk_widget_add_css_class(P.topbar_win, "panel-win");
    gtk_window_set_default_size(GTK_WINDOW(P.topbar_win),
                                P.screen_w, TOPBAR_HEIGHT);
    build_topbar();
    gtk_window_move(GTK_WINDOW(P.topbar_win), 0, 0);
    gtk_widget_set_visible(P.topbar_win, TRUE);

    /* ── Bottom dock window ── */
    P.dock_win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(P.dock_win), FALSE);
    gtk_window_set_deletable(GTK_WINDOW(P.dock_win), FALSE);
    gtk_window_set_resizable(GTK_WINDOW(P.dock_win), FALSE);
    gtk_widget_add_css_class(P.dock_win, "panel-win");
    gtk_window_set_default_size(GTK_WINDOW(P.dock_win),
                                P.screen_w, BOTTOMDOCK_HEIGHT);
    build_dock();
    gtk_window_move(GTK_WINDOW(P.dock_win), 0,
                    P.screen_h - BOTTOMDOCK_HEIGHT);
    gtk_widget_set_visible(P.dock_win, TRUE);

    /* Clock tick every second */
    g_timeout_add_seconds(1, clock_tick, NULL);
    clock_tick(NULL);  /* initial draw */

    fprintf(stdout, "[panel] Panel initialized (%dx%d screen)\n",
            P.screen_w, P.screen_h);
    return 0;
}

void panel_shutdown(void) {
    if (P.topbar_win) gtk_window_destroy(GTK_WINDOW(P.topbar_win));
    if (P.dock_win)   gtk_window_destroy(GTK_WINDOW(P.dock_win));
    fprintf(stdout, "[panel] Panel shut down\n");
}
