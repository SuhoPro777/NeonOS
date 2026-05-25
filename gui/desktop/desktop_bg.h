#ifndef DESKTOP_BG_H
#define DESKTOP_BG_H
#include <stdint.h>
void desktop_bg_init(uint32_t *fb, int w, int h, int style);
void desktop_bg_render(float dt);
void desktop_bg_set_style(int style);
#endif
