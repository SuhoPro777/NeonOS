/*
 * panel/panel.h — Top Bar + Bottom Dock API
 */
#ifndef NEON_PANEL_H
#define NEON_PANEL_H

#include <gtk/gtk.h>

int  panel_init(GtkApplication *app);
void panel_shutdown(void);
void panel_refresh_status(void);

#endif
