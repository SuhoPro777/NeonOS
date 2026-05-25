/*
 * compositor/compositor.h — NeonOS Desktop Renderer API
 *
 * GTK4 asosida animated desktop background va visual layer.
 *
 * ESLATMA: Bu modul "compositor" deb atalgan, lekin texnik jihatdan
 * u desktop renderer hisoblanadi. Haqiqiy compositor (oyna pixel
 * bufferlarini birlashtirish) Wayland protokolini talab qiladi.
 * Kelajakda wlroots integratsiyasi rejalashtirilgan.
 */
#ifndef NEON_COMPOSITOR_H
#define NEON_COMPOSITOR_H
#include <gtk/gtk.h>
int  compositor_init(GtkApplication *app);
void compositor_shutdown(void);
#endif
