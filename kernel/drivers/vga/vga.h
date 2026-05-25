#ifndef NEON_VGA_H
#define NEON_VGA_H

#include <stdint.h>

/* Already defined in kernel.h — guard against redefinition */
#ifndef VGA_COLOR_BLACK
#define VGA_COLOR_BLACK   0
#define VGA_COLOR_BLUE    1
#define VGA_COLOR_GREEN   2
#define VGA_COLOR_CYAN    3
#define VGA_COLOR_RED     4
#define VGA_COLOR_MAGENTA 5
#define VGA_COLOR_BROWN   6
#define VGA_COLOR_WHITE   7
#define VGA_COLOR_BRIGHT  8
#endif

void vga_init(void);
void vga_clear(void);
void vga_set_color(uint8_t fg, uint8_t bg);
void vga_putchar(char c);
void vga_print(const char *str);
void vga_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

#endif /* NEON_VGA_H */
