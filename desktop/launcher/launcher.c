/*
 * launcher/launcher.c — NeonOS Left App Launcher
 *
 * Collapsed: 56px icon strip
 * Expanded:  200px icon + label list
 * Kategoriyalar: SYSTEM · SECURITY · NETWORK · DEV · TOOLS
 * Auto-icon: rangli badge (2 harf) — hech qanday rasm fayli yo'q
 */

#include "launcher.h"
#include "../neon_desktop.h"
#include "../wm/wm.h"
#include "../theme/theme.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <gtk/gtk.h>
#include <cairo/cairo.h>

/* ─────────────────────────────────────────────────
 *  APP REGISTRY
 * ───────────────────────────────────────────────── */
typedef struct {
    const char  *id;
    const char  *name;
    const char  *abbr;     /* 2-char auto-icon text  */
    AppCategory  cat;
    const char  *exec;     /* command to run         */
} LaunchEntry;

static const LaunchEntry APPS[] = {
    /* SYSTEM */
    { "files",    "Files",      "FL", CAT_FILES,    "neon-files"    },
    { "terminal", "Terminal",   "Sh", CAT_SYSTEM,   "neon-shell"    },
    { "settings", "Settings",  "St", CAT_SYSTEM,   "neon-settings" },
    { "sysmon",   "SysMon",    "SM", CAT_SYSTEM,   "neon-sysmon"   },
    /* SECURITY */
    { "security", "Security",  "SC", CAT_SECURITY, "neon-sec"      },
    { "sniffer",  "NeonSniff", "NS", CAT_SECURITY, "neon-sniff"    },
    { "fileguard","FileGuard", "FG", CAT_SECURITY, "neon-fim"      },
    { "honeypot", "HoneyPot",  "HP", CAT_SECURITY, "neon-honey"    },
    { "sandbox",  "Sandbox",   "SB", CAT_SECURITY, "neon-sandbox"  },
    { "vault",    "SecVault",  "SV", CAT_SECURITY, "neon-vault"    },
    { "ids",      "IDS/IPS",   "ID", CAT_SECURITY, "neon-ids"      },
    { "privesc",  "PrivEsc",   "PE", CAT_SECURITY, "neon-privesc"  },
    /* NETWORK */
    { "browser",  "Browser",   "Br", CAT_NETWORK,  "neon-browser"  },
    { "proxy",    "NeonProxy", "PX", CAT_NETWORK,  "neon-proxy"    },
    { "mitm",     "MITM",      "MT", CAT_NETWORK,  "neon-mitm"     },
    { "netscan",  "NetScan",   "NS", CAT_NETWORK,  "neon-scan"     },
    { "vpn",      "NeonVPN",   "VN", CAT_NETWORK,  "neon-vpn"      },
    /* DEV */
    { "editor",   "NeonEdit",  "Ed", CAT_DEV,      "neon-edit"     },
    { "debugger", "Debugger",  "Db", CAT_DEV,      "neon-dbg"      },
    { "compiler", "Compiler",  "Cc", CAT_DEV,      "neon-cc"       },
    /* TOOLS */
    { "calc",     "Calc",      "Ca", CAT_TOOLS,    "neon-calc"     },
    { "notes",    "Notes",     "No", CAT_TOOLS,    "neon-notes"    },
};
#define APP_COUNT ((int)(sizeof(APPS)/sizeof(APPS[0])))

/* ─────────────────────────────────────────────────
 *  STATE
 * ───────────────────────────────────────────────── */
static struct {
    GtkApplication *app;
    GtkWidget      *win;
    GtkWidget      *main_box;
    GtkWidget      *scroll;
    GtkWidget      *list_box;
    GtkWidget      *toggle_btn;

    bool            expanded;
    int             screen_h;

    /* Search filter */
    char            filter[64];
} L = {0};

/* ─────────────────────────────────────────────────
 *  AUTO-ICON DRAW  (Cairo, no image files)
 * ───────────────────────────────────────────────── */
static void autoicon_draw(GtkDrawingArea *da, cairo_t *cr,
                          int w, int h, gpointer data) {
    (void)da;
    const LaunchEntry *e = (const LaunchEntry *)data;
    uint32_t col = neon_cat_colour(e->cat);

    double r = ((col >> 16) & 0xFF) / 255.0;
    double g = ((col >>  8) & 0xFF) / 255.0;
    double b = ( col        & 0xFF) / 255.0;

    /* Background circle with category colour */
    cairo_arc(cr, w/2.0, h/2.0, w/2.0 - 1, 0, 2*G_PI);
    cairo_set_source_rgba(cr, r, g, b, 0.15);
    cairo_fill(cr);

    /* Border */
    cairo_arc(cr, w/2.0, h/2.0, w/2.0 - 1, 0, 2*G_PI);
    cairo_set_source_rgba(cr, r, g, b, 0.7);
    cairo_set_line_width(cr, 1.2);
    cairo_stroke(cr);

    /* 2-letter abbreviation */
    cairo_select_font_face(cr, "Share Tech Mono",
                           CAIRO_FONT_SLANT_NORMAL,
                           CAIRO_FONT_WEIGHT_BOLD);
    cairo_set_font_size(cr, 9.0);
    cairo_text_extents_t ext;
    cairo_text_extents(cr, e->abbr, &ext);
    double tx = w/2.0 - ext.width/2.0 - ext.x_bearing;
    double ty = h/2.0 - ext.height/2.0 - ext.y_bearing;
    cairo_set_source_rgba(cr, r, g, b, 1.0);
    cairo_move_to(cr, tx, ty);
    cairo_show_text(cr, e->abbr);
}

/* ─────────────────────────────────────────────────
 *  LAUNCH APP
 * ───────────────────────────────────────────────── */
static void launch_app(const LaunchEntry *e) {
    fprintf(stdout, "[launcher] Launch: %s → %s\n", e->name, e->exec);
    /* Try spawning; fall back to creating a placeholder window */
    GError *err = NULL;
    char *argv[] = { (char *)e->exec, NULL };
    if (!g_spawn_async(NULL, argv, NULL,
                       G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, &err)) {
        g_error_free(err);
        /* Fallback: open a named window */
        wm_create_window(0, e->name, 200, 100, 640, 440, WF_RESIZABLE);
    }
}

/* ─────────────────────────────────────────────────
 *  BUILD ONE APP ROW
 * ───────────────────────────────────────────────── */
static GtkWidget *make_app_row(const LaunchEntry *e) {
    GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_widget_add_css_class(row, "app-row");
    gtk_widget_set_margin_start(row, 6);
    gtk_widget_set_margin_end(row, 6);
    gtk_widget_set_margin_top(row, 2);
    gtk_widget_set_margin_bottom(row, 2);

    /* Auto-icon (Cairo drawing area, 28×28) */
    GtkWidget *icon_da = gtk_drawing_area_new();
    gtk_widget_set_size_request(icon_da, 28, 28);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(icon_da),
                                   autoicon_draw, (gpointer)e, NULL);
    gtk_widget_set_valign(icon_da, GTK_ALIGN_CENTER);
    gtk_box_append(GTK_BOX(row), icon_da);

    /* Label (only visible when expanded) */
    GtkWidget *lbl = gtk_label_new(e->name);
    gtk_widget_add_css_class(lbl, "app-label");
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);
    gtk_widget_set_hexpand(lbl, TRUE);
    gtk_box_append(GTK_BOX(row), lbl);

    /* Store pointers for show/hide on expand */
    g_object_set_data(G_OBJECT(row), "label", lbl);

    /* Click → launch */
    GtkGestureClick *gc = GTK_GESTURE_CLICK(gtk_gesture_click_new());
    g_signal_connect_swapped(gc, "pressed",
                              G_CALLBACK(launch_app), (gpointer)e);
    gtk_widget_add_controller(row, GTK_EVENT_CONTROLLER(gc));

    /* Hover effect via CSS class toggle */
    GtkEventController *motion = gtk_event_controller_motion_new();
    g_signal_connect_swapped(motion, "enter",
                              G_CALLBACK(gtk_widget_add_css_class),
                              row);
    gtk_widget_add_controller(row, motion);

    return row;
}

/* ─────────────────────────────────────────────────
 *  CATEGORY HEADER
 * ───────────────────────────────────────────────── */
static GtkWidget *make_cat_header(const char *label) {
    GtkWidget *lbl = gtk_label_new(label);
    gtk_widget_add_css_class(lbl, "cat-header");
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);
    gtk_widget_set_margin_start(lbl, 10);
    gtk_widget_set_margin_top(lbl, 10);
    gtk_widget_set_margin_bottom(lbl, 2);
    g_object_set_data(G_OBJECT(lbl), "is-cat-header", GINT_TO_POINTER(1));
    return lbl;
}

/* ─────────────────────────────────────────────────
 *  POPULATE LIST
 * ───────────────────────────────────────────────── */
static void populate_list(void) {
    /* Remove all children */
    GtkWidget *child;
    while ((child = gtk_widget_get_first_child(GTK_WIDGET(L.list_box))))
        gtk_list_box_remove(GTK_LIST_BOX(L.list_box), child);

    AppCategory last_cat = (AppCategory)-1;
    const char *cat_names[] = {
        "SYSTEM","SECURITY","NETWORK","FILES","DEV","TOOLS","OFFICE","MEDIA"
    };

    for (int i = 0; i < APP_COUNT; i++) {
        const LaunchEntry *e = &APPS[i];

        /* Filter */
        if (L.filter[0]) {
            char low_name[64];
            strncpy(low_name, e->name, 63);
            for (char *p = low_name; *p; p++) *p = tolower(*p);
            char low_filter[64];
            strncpy(low_filter, L.filter, 63);
            for (char *p = low_filter; *p; p++) *p = tolower(*p);
            if (!strstr(low_name, low_filter)) continue;
        }

        /* Category header */
        if (e->cat != last_cat) {
            GtkWidget *hdr = make_cat_header(cat_names[e->cat]);
            gtk_list_box_append(GTK_LIST_BOX(L.list_box), hdr);
            last_cat = e->cat;
        }

        GtkWidget *row = make_app_row(e);
        gtk_list_box_append(GTK_LIST_BOX(L.list_box), row);
    }
}

/* ─────────────────────────────────────────────────
 *  EXPAND / COLLAPSE
 * ───────────────────────────────────────────────── */
static void apply_expand(void) {
    int target_w = L.expanded ? LEFT_PANEL_EXPANDED : LEFT_PANEL_COLLAPSED;
    gtk_window_resize(GTK_WINDOW(L.win), target_w, L.screen_h);

    /* Show/hide labels */
    GtkWidget *row = gtk_widget_get_first_child(GTK_WIDGET(L.list_box));
    while (row) {
        GtkWidget *lbl = g_object_get_data(G_OBJECT(row), "label");
        if (lbl) {
            gtk_widget_set_visible(lbl, L.expanded);
        }
        /* cat headers: only show when expanded */
        if (g_object_get_data(G_OBJECT(row), "is-cat-header")) {
            gtk_widget_set_visible(row, L.expanded);
        }
        row = gtk_widget_get_next_sibling(row);
    }
}

/* ─────────────────────────────────────────────────
 *  PUBLIC API
 * ───────────────────────────────────────────────── */
void launcher_toggle(void) {
    L.expanded = !L.expanded;
    apply_expand();
}

void launcher_search(const char *query) {
    strncpy(L.filter, query ? query : "", 63);
    populate_list();
    if (!L.expanded) {
        L.expanded = true;
        apply_expand();
    }
}

/* ─────────────────────────────────────────────────
 *  INIT
 * ───────────────────────────────────────────────── */
int launcher_init(GtkApplication *app) {
    L.app = app;

    /* Screen height */
    GdkDisplay  *dsp = gdk_display_get_default();
    GListModel  *mons = gdk_display_get_monitors(dsp);
    GdkMonitor  *mon  = GDK_MONITOR(g_list_model_get_item(mons, 0));
    GdkRectangle geom;
    gdk_monitor_get_geometry(mon, &geom);
    L.screen_h = geom.height - TOPBAR_HEIGHT - BOTTOMDOCK_HEIGHT;

    /* Window */
    L.win = gtk_application_window_new(app);
    gtk_window_set_decorated(GTK_WINDOW(L.win), FALSE);
    gtk_window_set_deletable(GTK_WINDOW(L.win), FALSE);
    gtk_window_set_resizable(GTK_WINDOW(L.win), FALSE);
    gtk_widget_add_css_class(L.win, "launcher-win");
    gtk_window_set_default_size(GTK_WINDOW(L.win),
                                LEFT_PANEL_COLLAPSED, L.screen_h);

    /* Main VBox */
    L.main_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_window_set_child(GTK_WINDOW(L.win), L.main_box);

    /* Toggle button */
    L.toggle_btn = gtk_button_new_with_label("☰");
    gtk_widget_add_css_class(L.toggle_btn, "launcher-toggle");
    gtk_widget_set_size_request(L.toggle_btn, -1, 36);
    gtk_widget_set_margin_top(L.toggle_btn, 4);
    gtk_widget_set_margin_bottom(L.toggle_btn, 4);
    gtk_widget_set_margin_start(L.toggle_btn, 6);
    gtk_widget_set_margin_end(L.toggle_btn, 6);
    g_signal_connect_swapped(L.toggle_btn, "clicked",
                              G_CALLBACK(launcher_toggle), NULL);
    gtk_box_append(GTK_BOX(L.main_box), L.toggle_btn);

    /* Scrolled list */
    L.scroll = gtk_scrolled_window_new();
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(L.scroll),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_widget_set_vexpand(L.scroll, TRUE);
    gtk_box_append(GTK_BOX(L.main_box), L.scroll);

    L.list_box = GTK_WIDGET(gtk_list_box_new());
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(L.list_box),
                                    GTK_SELECTION_NONE);
    gtk_widget_add_css_class(L.list_box, "launcher-list");
    gtk_scrolled_window_set_child(GTK_SCROLLED_WINDOW(L.scroll), L.list_box);

    populate_list();
    apply_expand();

    gtk_window_move(GTK_WINDOW(L.win), 0, TOPBAR_HEIGHT);
    gtk_widget_set_visible(L.win, TRUE);

    fprintf(stdout, "[launcher] Launcher initialized (%d apps)\n", APP_COUNT);
    return 0;
}

void launcher_shutdown(void) {
    if (L.win) gtk_window_destroy(GTK_WINDOW(L.win));
    fprintf(stdout, "[launcher] Launcher shut down\n");
}
