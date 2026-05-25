/*
 * theme/theme.h
 */
#ifndef NEON_THEME_H
#define NEON_THEME_H

#include <gtk/gtk.h>

void theme_apply_neon(GtkApplication *app);
void theme_apply_window_css(GtkWidget *win);

#endif
