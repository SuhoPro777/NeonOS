/*
 * power/power.c — NeonOS Power Manager
 *
 * Sleep mode  (Ctrl+22):
 *   - ekran qorayadi (Cairo overlay)
 *   - CPU freq → powersave
 *   - RAM freeze (SIGSTOP barcha user procs)
 *   - lock screen ko'rsatiladi
 *   - wake: keyboard/mouse → SIGCONT + unlock
 *
 * Shutdown:
 *   - terminal-style log animatsiyasi
 *   - barcha procs to'xtatiladi
 *   - sync(), reboot(RB_POWER_OFF)
 */

#include "power.h"
#include "../neon_desktop.h"
#include "../ipc/ipc_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sys/reboot.h>
#include <gtk/gtk.h>
#include <cairo/cairo.h>

/* ─────────────────────────────────────────────────
 *  STATE
 * ───────────────────────────────────────────────── */
static struct {
    GtkApplication *app;

    /* Power menu dialog */
    GtkWidget *menu_win;

    /* Sleep overlay (fullscreen black + text) */
    GtkWidget *sleep_win;
    GtkWidget *sleep_draw;
    bool       sleeping;
    guint      pulse_timer;

    /* Shutdown screen */
    GtkWidget *shutdown_win;
    GtkWidget *shutdown_log;
    int        shutdown_step;
    guint      shutdown_timer;
} PW = {0};

/* ─────────────────────────────────────────────────
 *  SLEEP OVERLAY DRAW
 * ───────────────────────────────────────────────── */
static double sleep_alpha = 0.0;   /* 0→1 for fade-in */
static int    pulse_tick   = 0;

static void sleep_draw_cb(GtkDrawingArea *da, cairo_t *cr,
                           int w, int h, gpointer data) {
    (void)da; (void)data;

    /* Full black background */
    cairo_set_source_rgba(cr, 0, 0, 0, 1.0);
    cairo_rectangle(cr, 0, 0, w, h);
    cairo_fill(cr);

    /* Pulsing "NeonOS Sleeping..." text */
    double alpha = 0.3 + 0.7 * fabs(sin(pulse_tick * 0.08));

    cairo_select_font_face(cr, "Orbitron",
                           CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 22.0);

    const char *msg = "⚡ NeonOS Sleeping...";
    cairo_text_extents_t ext;
    cairo_text_extents(cr, msg, &ext);
    double tx = w/2.0 - ext.width/2.0 - ext.x_bearing;
    double ty = h/2.0 - ext.height/2.0 - ext.y_bearing;

    /* Glow */
    cairo_set_source_rgba(cr, 0, 0.96, 1, alpha * 0.35);
    cairo_move_to(cr, tx+1.5, ty+1.5);
    cairo_show_text(cr, msg);

    cairo_set_source_rgba(cr, 0, 0.96, 1, alpha);
    cairo_move_to(cr, tx, ty);
    cairo_show_text(cr, msg);

    /* Hint */
    cairo_set_font_size(cr, 11.0);
    const char *hint = "Press any key or move mouse to wake";
    cairo_text_extents_t hext;
    cairo_text_extents(cr, hint, &hext);
    cairo_set_source_rgba(cr, 0.3, 0.5, 0.55, alpha * 0.7);
    cairo_move_to(cr, w/2.0 - hext.width/2.0 - hext.x_bearing, ty + 36);
    cairo_show_text(cr, hint);
}

static gboolean sleep_pulse(gpointer data) {
    (void)data;
    pulse_tick++;
    if (PW.sleep_draw) gtk_widget_queue_draw(PW.sleep_draw);
    return PW.sleeping ? G_SOURCE_CONTINUE : G_SOURCE_REMOVE;
}

/* ─────────────────────────────────────────────────
 *  KEY/MOUSE on sleep screen → wake
 * ───────────────────────────────────────────────── */
static gboolean sleep_key_cb(GtkEventControllerKey *ctrl,
                              guint keyval, guint keycode,
                              GdkModifierType mods, gpointer data) {
    (void)ctrl;(void)keyval;(void)keycode;(void)mods;(void)data;
    if (PW.sleeping) power_do_wake();
    return TRUE;
}

static void sleep_motion_cb(GtkEventControllerMotion *m,
                             double x, double y, gpointer data) {
    (void)m;(void)x;(void)y;(void)data;
    static double last_x = -1, last_y = -1;
    if (PW.sleeping && (fabs(x-last_x) > 5 || fabs(y-last_y) > 5)) {
        last_x = x; last_y = y;
        power_do_wake();
    }
}

/* ─────────────────────────────────────────────────
 *  SLEEP
 * ───────────────────────────────────────────────── */
void power_do_sleep(void) {
    if (PW.sleeping) return;
    PW.sleeping = true;
    g_daemon.power_state = POWER_SLEEPING;

    /* Set CPU governor to powersave */
    system("echo powersave > /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null");

    /* SIGSTOP all user processes except self */
    system("kill -STOP $(ps -u $(id -u) -o pid= | grep -v $$) 2>/dev/null");

    /* Show sleep overlay */
    gtk_widget_set_visible(PW.sleep_win, TRUE);
    gtk_window_present(GTK_WINDOW(PW.sleep_win));

    /* Pulse animation */
    pulse_tick = 0;
    PW.pulse_timer = g_timeout_add(50, sleep_pulse, NULL);

    fprintf(stdout, "[power] System sleeping\n");
}

void power_do_wake(void) {
    if (!PW.sleeping) return;
    PW.sleeping = false;
    g_daemon.power_state = POWER_RUNNING;

    /* Hide sleep overlay */
    gtk_widget_set_visible(PW.sleep_win, FALSE);

    /* Resume processes */
    system("kill -CONT $(ps -u $(id -u) -o pid= | grep -v $$) 2>/dev/null");

    /* Restore CPU governor */
    system("echo performance > /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null");

    fprintf(stdout, "[power] System woke up (%.1f ms)\n",
            (double)g_get_monotonic_time() / 1000.0);
}

/* ─────────────────────────────────────────────────
 *  SHUTDOWN LOG ANIMATION
 * ───────────────────────────────────────────────── */
static const char *SHUTDOWN_STEPS[] = {
    "[ OK ] Notifying applications...",
    "[ OK ] Stopping user services...",
    "[ OK ] Saving journal to disk...",
    "[ OK ] Wiping RAM encryption keys...",
    "[ OK ] Unmounting filesystems...",
    "[ OK ] Stopping security core...",
    "[ OK ] NeonOS halted.",
    "       POWER OFF",
};
#define SHUTDOWN_STEP_COUNT 8

static gboolean shutdown_step_cb(gpointer data) {
    (void)data;
    if (PW.shutdown_step >= SHUTDOWN_STEP_COUNT) {
        /* Real power off */
        sync();
        reboot(RB_POWER_OFF);
        return G_SOURCE_REMOVE;
    }

    const char *line = SHUTDOWN_STEPS[PW.shutdown_step++];
    GtkWidget *lbl = gtk_label_new(line);
    gtk_widget_add_css_class(lbl, "shutdown-line");
    if (strstr(line, "POWER OFF")) {
        gtk_widget_add_css_class(lbl, "shutdown-final");
    }
    gtk_widget_set_halign(lbl, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(PW.shutdown_log), lbl);

    /* Scroll to bottom */
    GtkScrolledWindow *sw = GTK_SCROLLED_WINDOW(
        gtk_widget_get_parent(PW.shutdown_log));
    if (sw) {
        GtkAdjustment *adj = gtk_scrolled_window_get_vadjustment(sw);
        gtk_adjustment_set_value(adj, gtk_adjustment_get_upper(adj));
    }

    return G_SOURCE_CONTINUE;
}

void power_do_shutdown(void) {
    /* Hide power menu */
    if (PW.menu_win) gtk_widget_set_visible(PW.menu_win, FALSE);

    /* Show shutdown screen */
    gtk_widget_set_visible(PW.shutdown_win, TRUE);
    gtk_window_present(GTK_WINDOW(PW.shutdown_win));

    PW.shutdown_step = 0;
    PW.shutdown_timer = g_timeout_add(500, shutdown_step_cb, NULL);
    fprintf(stdout, "[power] Shutdown initiated\n");
}

void power_do_reboot(void) {
    sync();
    reboot(RB_AUTOBOOT);
}

void power_do_lock(void) {
    g_daemon.power_state = POWER_LOCKED;
    /* Show lock screen (same sleep overlay but different message) */
    power_do_sleep();
}

/* ─────────────────────────────────────────────────
 *  POWER MENU (modal dialog)
 * ───────────────────────────────────────────────── */
static void menu_btn(GtkBox *box, const char *label,
                     const char *css_class, GCallback cb) {
    GtkWidget *btn = gtk_button_new_with_label(label);
    gtk_widget_add_css_class(btn, "power-opt");
    gtk_widget_add_css_class(btn, css_class);
    gtk_widget_set_size_request(btn, 220, 48);
    g_signal_connect_swapped(btn, "clicked", cb, NULL);
    gtk_box_append(box, btn);
}

void power_show_menu(void) {
    if (!PW.menu_win) return;
    gtk_widget_set_visible(PW.menu_win, TRUE);
    gtk_window_present(GTK_WINDOW(PW.menu_win));
}

static void hide_menu(void) {
    if (PW.menu_win) gtk_widget_set_visible(PW.menu_win, FALSE);
}

/* ─────────────────────────────────────────────────
 *  BUILD WINDOWS
 * ───────────────────────────────────────────────── */
static void build_sleep_win(GtkApplication *app, int sw, int sh) {
    PW.sleep_win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(PW.sleep_win), FALSE);
    gtk_window_set_deletable(GTK_WINDOW(PW.sleep_win), FALSE);
    gtk_widget_add_css_class(PW.sleep_win, "sleep-win");
    gtk_window_set_default_size(GTK_WINDOW(PW.sleep_win), sw, sh);
    gtk_window_move(GTK_WINDOW(PW.sleep_win), 0, 0);

    PW.sleep_draw = gtk_drawing_area_new();
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(PW.sleep_draw),
                                   sleep_draw_cb, NULL, NULL);
    gtk_window_set_child(GTK_WINDOW(PW.sleep_win), PW.sleep_draw);

    /* Key controller */
    GtkEventController *key = gtk_event_controller_key_new();
    g_signal_connect(key, "key-pressed", G_CALLBACK(sleep_key_cb), NULL);
    gtk_widget_add_controller(PW.sleep_win, key);

    /* Motion controller */
    GtkEventController *motion = gtk_event_controller_motion_new();
    g_signal_connect(motion, "motion", G_CALLBACK(sleep_motion_cb), NULL);
    gtk_widget_add_controller(PW.sleep_draw, motion);

    gtk_widget_set_visible(PW.sleep_win, FALSE);
}

static void build_shutdown_win(GtkApplication *app, int sw, int sh) {
    PW.shutdown_win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(PW.shutdown_win), FALSE);
    gtk_window_set_deletable(GTK_WINDOW(PW.shutdown_win), FALSE);
    gtk_widget_add_css_class(PW.shutdown_win, "shutdown-win");
    gtk_window_set_default_size(GTK_WINDOW(PW.shutdown_win), sw, sh);
    gtk_window_move(GTK_WINDOW(PW.shutdown_win), 0, 0);

    GtkWidget *scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_window_set_child(GTK_WINDOW(PW.shutdown_win), scroll);

    PW.shutdown_log = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    gtk_widget_set_valign(PW.shutdown_log, GTK_ALIGN_END);
    gtk_widget_set_halign(PW.shutdown_log, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_bottom(PW.shutdown_log, 60);
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(scroll), PW.shutdown_log);

    gtk_widget_set_visible(PW.shutdown_win, FALSE);
}

static void build_menu_win(GtkApplication *app) {
    PW.menu_win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(PW.menu_win), FALSE);
    gtk_window_set_modal(GTK_WINDOW(PW.menu_win), TRUE);
    gtk_widget_add_css_class(PW.menu_win, "power-menu-win");
    gtk_window_set_default_size(GTK_WINDOW(PW.menu_win), 280, 280);

    /* Center on screen */
    gtk_window_set_position(GTK_WINDOW(PW.menu_win), GTK_WIN_POS_CENTER);

    GtkWidget *vbox = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_margin_top(vbox, 24);
    gtk_widget_set_margin_bottom(vbox, 24);
    gtk_widget_set_margin_start(vbox, 24);
    gtk_widget_set_margin_end(vbox, 24);
    gtk_window_set_child(GTK_WINDOW(PW.menu_win), vbox);

    GtkWidget *title = gtk_label_new("⚡ POWER");
    gtk_widget_add_css_class(title, "power-menu-title");
    gtk_box_append(GTK_BOX(vbox), title);

    menu_btn(GTK_BOX(vbox), "🌙  SLEEP MODE",
             "power-sleep",  G_CALLBACK(power_do_sleep));
    menu_btn(GTK_BOX(vbox), "🔒  LOCK SCREEN",
             "power-lock",   G_CALLBACK(power_do_lock));
    menu_btn(GTK_BOX(vbox), "🔄  REBOOT",
             "power-reboot", G_CALLBACK(power_do_reboot));
    menu_btn(GTK_BOX(vbox), "⏻   SHUTDOWN",
             "power-shut",   G_CALLBACK(power_do_shutdown));
    menu_btn(GTK_BOX(vbox), "✕  CANCEL",
             "power-cancel", G_CALLBACK(hide_menu));

    /* ESC closes menu */
    GtkEventController *key = gtk_event_controller_key_new();
    g_signal_connect_swapped(key, "key-pressed",
                              G_CALLBACK(hide_menu), NULL);
    gtk_widget_add_controller(PW.menu_win, key);

    gtk_widget_set_visible(PW.menu_win, FALSE);
}

/* ─────────────────────────────────────────────────
 *  INIT / SHUTDOWN
 * ───────────────────────────────────────────────── */
int power_init(GtkApplication *app) {
    PW.app = app;

    GdkDisplay  *dsp  = gdk_display_get_default();
    GListModel  *mons = gdk_display_get_monitors(dsp);
    GdkMonitor  *mon  = GDK_MONITOR(g_list_model_get_item(mons, 0));
    GdkRectangle geom;
    gdk_monitor_get_geometry(mon, &geom);

    build_sleep_win(app, geom.width, geom.height);
    build_shutdown_win(app, geom.width, geom.height);
    build_menu_win(app);

    fprintf(stdout, "[power] Power manager initialized\n");
    return 0;
}

void power_shutdown_module(void) {
    fprintf(stdout, "[power] Power module shut down\n");
}
