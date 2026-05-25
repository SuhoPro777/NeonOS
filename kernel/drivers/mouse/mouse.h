#ifndef NEON_MOUSE_H
#define NEON_MOUSE_H
#include <stdint.h>
void    mouse_init(void);
void    mouse_handler(void);
void    mouse_get_pos(int *x, int *y);
uint8_t mouse_get_buttons(void);
#endif
