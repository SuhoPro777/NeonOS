/*
 * theme/theme.c — NeonOS GTK4 CSS Theme
 *
 * Barcha neon stil shu yerda. GTK CSS Provider orqali
 * runtime'da yuklanadi — hech qanday faylga ehtiyoj yo'q.
 */

#include "theme.h"
#include "../neon_desktop.h"
#include <gtk/gtk.h>
#include <stdio.h>

/* ─────────────────────────────────────────────────
 *  MASTER CSS
 * ───────────────────────────────────────────────── */
static const char NEON_CSS[] =

/* ── Base ── */
"* { "
"  font-family: 'Rajdhani', 'Share Tech Mono', monospace; "
"  color: #c8e8f0; "
"  -gtk-icon-style: regular; "
"} "

/* ── Scrollbars ── */
"scrollbar { background: transparent; border: none; min-width: 4px; } "
"scrollbar slider { background: rgba(0,245,255,0.2); border-radius: 2px; min-width: 3px; } "
"scrollbar slider:hover { background: rgba(0,245,255,0.4); } "

/* ── Panel windows (topbar + dock) ── */
".panel-win { "
"  background: rgba(2,4,8,0.97); "
"  border: none; "
"} "

/* ── Top bar logo ── */
".tb-logo { "
"  font-family: 'Orbitron', monospace; "
"  font-size: 13px; font-weight: 900; "
"  color: #00f5ff; "
"  letter-spacing: 3px; "
"  text-shadow: 0 0 12px #00f5ff; "
"} "

/* ── Top bar buttons ── */
".tb-btn { "
"  background: rgba(0,245,255,0.04); "
"  border: 1px solid rgba(0,245,255,0.15); "
"  border-radius: 3px; "
"  color: #c8e8f0; "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 11px; "
"  padding: 3px 10px; "
"  transition: all 150ms ease; "
"} "
".tb-btn:hover { "
"  background: rgba(0,245,255,0.10); "
"  border-color: #00f5ff; "
"  color: #00f5ff; "
"  box-shadow: 0 0 8px rgba(0,245,255,0.25); "
"} "

/* ── Search entry ── */
".tb-search { "
"  background: rgba(0,245,255,0.04); "
"  border: 1px solid rgba(0,245,255,0.15); "
"  border-radius: 3px; "
"  color: #c8e8f0; "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 11px; "
"  padding: 3px 10px; "
"  min-height: 26px; "
"} "
".tb-search:focus { "
"  border-color: rgba(0,245,255,0.5); "
"  box-shadow: 0 0 6px rgba(0,245,255,0.15); "
"  outline: none; "
"} "

/* ── Status labels ── */
".tb-status { "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 11px; "
"  color: #4a7a88; "
"  padding: 0 4px; "
"} "

/* ── Clock ── */
".tb-clock { "
"  font-family: 'Orbitron', monospace; "
"  font-size: 13px; font-weight: 700; "
"  color: #00f5ff; "
"  text-shadow: 0 0 8px rgba(0,245,255,0.6); "
"  padding: 0 6px; "
"} "

/* ── Separator ── */
".tb-sep { "
"  background: rgba(0,245,255,0.12); "
"  min-width: 1px; min-height: 18px; "
"  margin: 0 3px; "
"} "

/* ── Power button ── */
".power-btn { "
"  background: rgba(255,0,122,0.06); "
"  border: 1px solid rgba(255,0,122,0.4); "
"  border-radius: 3px; "
"  color: #ff007a; "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 11px; "
"  padding: 3px 10px; "
"  transition: all 150ms ease; "
"} "
".power-btn:hover { "
"  background: rgba(255,0,122,0.18); "
"  box-shadow: 0 0 12px rgba(255,0,122,0.35); "
"} "

/* ── Dock ── */
".dock-item { "
"  background: transparent; "
"  border: 1px solid transparent; "
"  border-radius: 6px; "
"  padding: 4px 8px; "
"  transition: all 180ms cubic-bezier(0.4,0,0.2,1); "
"  cursor: pointer; "
"} "
".dock-item:hover, .dock-item-hover { "
"  background: rgba(0,245,255,0.06); "
"  border-color: rgba(0,245,255,0.4); "
"  margin-top: -4px; "
"} "
".dock-icon { font-size: 18px; } "
".dock-label { "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 9px; "
"  color: #4a7a88; "
"  letter-spacing: 1px; "
"} "
".dock-sep { "
"  background: rgba(0,245,255,0.12); "
"  min-width: 1px; "
"  margin: 8px 4px; "
"} "

/* ── Launcher ── */
".launcher-win { "
"  background: rgba(2,4,12,0.97); "
"  border-right: 1px solid rgba(0,245,255,0.12); "
"} "
".launcher-toggle { "
"  background: rgba(0,245,255,0.04); "
"  border: 1px solid rgba(0,245,255,0.15); "
"  border-radius: 3px; "
"  color: #00f5ff; "
"  font-size: 14px; "
"  transition: all 150ms; "
"} "
".launcher-toggle:hover { "
"  background: rgba(0,245,255,0.10); "
"  box-shadow: 0 0 8px rgba(0,245,255,0.25); "
"} "
".launcher-list { "
"  background: transparent; "
"} "
".launcher-list row { "
"  background: transparent; "
"  border: none; "
"  padding: 0; "
"} "
".launcher-list row:hover { "
"  background: rgba(0,245,255,0.04); "
"} "
".app-row { "
"  border-radius: 4px; "
"  transition: background 120ms; "
"} "
".app-row:hover { "
"  background: rgba(0,245,255,0.06); "
"} "
".app-label { "
"  font-family: 'Rajdhani', sans-serif; "
"  font-size: 13px; font-weight: 600; "
"  color: #c8e8f0; "
"} "
".cat-header { "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 9px; "
"  color: #4a7a88; "
"  letter-spacing: 2px; "
"} "

/* ── App Windows (NeonWindow) ── */
".neon-window { "
"  background: rgba(3,8,18,0.96); "
"  border: 1px solid rgba(0,245,255,0.15); "
"  border-radius: 8px; "
"  box-shadow: 0 0 40px rgba(0,0,0,0.8), "
"              0 0 1px rgba(0,245,255,0.2); "
"} "
".neon-window:focus-within { "
"  border-color: rgba(0,245,255,0.35); "
"  box-shadow: 0 0 60px rgba(0,0,0,0.9), "
"              0 0 20px rgba(0,245,255,0.08); "
"} "

/* Window open animation */
"@keyframes win-open { "
"  from { opacity: 0; transform: scale(0.88); } "
"  to   { opacity: 1; transform: scale(1.00); } "
"} "
".win-opening { "
"  animation: win-open 250ms cubic-bezier(0.34,1.56,0.64,1) forwards; "
"} "

/* Window close animation */
"@keyframes win-close { "
"  from { opacity: 1; transform: scale(1.00); } "
"  to   { opacity: 0; transform: scale(0.92); } "
"} "
".win-closing { "
"  animation: win-close 200ms ease forwards; "
"} "

/* ── Sleep screen ── */
".sleep-win { "
"  background: #000000; "
"} "

/* ── Shutdown screen ── */
".shutdown-win { "
"  background: #000000; "
"} "
".shutdown-line { "
"  font-family: 'Share Tech Mono', monospace; "
"  font-size: 13px; "
"  color: #4a7a88; "
"  letter-spacing: 1px; "
"} "
".shutdown-final { "
"  font-family: 'Orbitron', monospace; "
"  font-size: 22px; font-weight: 900; "
"  color: rgba(255,255,255,0.15); "
"  letter-spacing: 8px; "
"  margin-top: 20px; "
"} "

/* ── Power menu ── */
".power-menu-win { "
"  background: rgba(3,6,14,0.98); "
"  border: 1px solid rgba(0,245,255,0.2); "
"  border-radius: 8px; "
"  box-shadow: 0 0 60px rgba(0,0,0,0.9), "
"              0 0 30px rgba(0,245,255,0.1); "
"} "
".power-menu-title { "
"  font-family: 'Orbitron', monospace; "
"  font-size: 20px; font-weight: 900; "
"  color: #00f5ff; "
"  letter-spacing: 4px; "
"  margin-bottom: 8px; "
"} "
".power-opt { "
"  border-radius: 5px; "
"  font-family: 'Orbitron', monospace; "
"  font-size: 11px; font-weight: 700; "
"  letter-spacing: 2px; "
"  transition: all 180ms ease; "
"  padding: 12px 20px; "
"} "
".power-sleep { "
"  background: rgba(0,245,255,0.06); "
"  border: 1px solid rgba(0,245,255,0.4); "
"  color: #00f5ff; "
"} "
".power-sleep:hover { "
"  background: rgba(0,245,255,0.16); "
"  box-shadow: 0 0 16px rgba(0,245,255,0.3); "
"} "
".power-lock { "
"  background: rgba(191,0,255,0.06); "
"  border: 1px solid rgba(191,0,255,0.4); "
"  color: #bf00ff; "
"} "
".power-lock:hover { "
"  background: rgba(191,0,255,0.16); "
"  box-shadow: 0 0 16px rgba(191,0,255,0.3); "
"} "
".power-reboot { "
"  background: rgba(255,102,0,0.06); "
"  border: 1px solid rgba(255,102,0,0.4); "
"  color: #ff6600; "
"} "
".power-reboot:hover { "
"  background: rgba(255,102,0,0.16); "
"  box-shadow: 0 0 16px rgba(255,102,0,0.3); "
"} "
".power-shut { "
"  background: rgba(255,0,122,0.06); "
"  border: 1px solid rgba(255,0,122,0.4); "
"  color: #ff007a; "
"} "
".power-shut:hover { "
"  background: rgba(255,0,122,0.16); "
"  box-shadow: 0 0 16px rgba(255,0,122,0.3); "
"} "
".power-cancel { "
"  background: transparent; "
"  border: 1px solid rgba(255,255,255,0.1); "
"  color: #4a7a88; "
"} "
".power-cancel:hover { "
"  border-color: rgba(255,255,255,0.25); "
"  color: #c8e8f0; "
"} "
;

/* ─────────────────────────────────────────────────
 *  APPLY TO APPLICATION
 * ───────────────────────────────────────────────── */
void theme_apply_neon(GtkApplication *app) {
    (void)app;

    GtkCssProvider *provider = gtk_css_provider_new();
    gtk_css_provider_load_from_string(provider, NEON_CSS);

    gtk_style_context_add_provider_for_display(
        gdk_display_get_default(),
        GTK_STYLE_PROVIDER(provider),
        GTK_STYLE_PROVIDER_PRIORITY_APPLICATION
    );

    g_object_unref(provider);
    fprintf(stdout, "[theme] Neon theme applied\n");
}

/* Apply CSS class to a specific window widget */
void theme_apply_window_css(GtkWidget *win) {
    gtk_widget_add_css_class(win, "neon-window");
}
