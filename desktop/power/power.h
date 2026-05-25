/*
 * power/power.h — Power Manager API
 */
#ifndef NEON_POWER_H
#define NEON_POWER_H

#include <gtk/gtk.h>

int  power_init(GtkApplication *app);
void power_shutdown_module(void);

void power_show_menu(void);
void power_do_sleep(void);
void power_do_wake(void);
void power_do_shutdown(void);
void power_do_reboot(void);
void power_do_lock(void);

#endif
