/*
 * launcher/launcher.h — Left App Launcher Panel API
 */
#ifndef NEON_LAUNCHER_H
#define NEON_LAUNCHER_H

#include <gtk/gtk.h>

int  launcher_init(GtkApplication *app);
void launcher_shutdown(void);
void launcher_toggle(void);
void launcher_search(const char *query);

#endif
