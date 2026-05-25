/*
 * NeonOS VGA Text Mode Driver
 * 80x25 text console, 16 colors
 * Port: 0x3D4/0x3D5 (CRTC)
 */

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>
#include "../../core/kernel.h"

/* VGA text buffer */
#define VGA_WIDTH   80
#define VGA_HEIGHT  25
#define VGA_MEMORY  ((volatile uint16_t *)0xB8000)

/* Port I/O */
static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t val;
    __asm__ volatile("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
}

/* State */
static uint8_t  vga_color = 0x07; /* white on black */
static uint16_t vga_cursor_x = 0;
static uint16_t vga_cursor_y = 0;

static uint16_t vga_entry(char c, uint8_t color) {
    return (uint16_t)c | ((uint16_t)color << 8);
}

static void vga_update_cursor(void) {
    uint16_t pos = vga_cursor_y * VGA_WIDTH + vga_cursor_x;
    outb(0x3D4, 0x0F);
    outb(0x3D5, (uint8_t)(pos & 0xFF));
    outb(0x3D4, 0x0E);
    outb(0x3D5, (uint8_t)((pos >> 8) & 0xFF));
}

void vga_init(void) {
    vga_color    = 0x07;
    vga_cursor_x = 0;
    vga_cursor_y = 0;
    vga_clear();
}

void vga_clear(void) {
    uint16_t blank = vga_entry(' ', vga_color);
    for (size_t i = 0; i < VGA_WIDTH * VGA_HEIGHT; i++)
        VGA_MEMORY[i] = blank;
    vga_cursor_x = 0;
    vga_cursor_y = 0;
    vga_update_cursor();
}

void vga_set_color(uint8_t fg, uint8_t bg) {
    /* bg high nibble, fg low nibble */
    vga_color = (uint8_t)((bg << 4) | (fg & 0x0F));
}

static void vga_scroll(void) {
    uint16_t blank = vga_entry(' ', vga_color);
    /* Move every row up by one */
    for (size_t y = 1; y < VGA_HEIGHT; y++)
        for (size_t x = 0; x < VGA_WIDTH; x++)
            VGA_MEMORY[(y - 1) * VGA_WIDTH + x] = VGA_MEMORY[y * VGA_WIDTH + x];
    /* Clear last row */
    for (size_t x = 0; x < VGA_WIDTH; x++)
        VGA_MEMORY[(VGA_HEIGHT - 1) * VGA_WIDTH + x] = blank;
    vga_cursor_y = VGA_HEIGHT - 1;
}

void vga_putchar(char c) {
    if (c == '\n') {
        vga_cursor_x = 0;
        vga_cursor_y++;
    } else if (c == '\r') {
        vga_cursor_x = 0;
    } else if (c == '\t') {
        vga_cursor_x = (uint16_t)((vga_cursor_x + 8) & ~7U);
    } else if (c == '\b') {
        if (vga_cursor_x > 0) {
            vga_cursor_x--;
            VGA_MEMORY[vga_cursor_y * VGA_WIDTH + vga_cursor_x] = vga_entry(' ', vga_color);
        }
    } else {
        /* Skip non-ASCII / Unicode box-drawing chars — print '?' instead */
        unsigned char uc = (unsigned char)c;
        char out = (uc >= 0x20 && uc < 0x7F) ? c : '?';
        VGA_MEMORY[vga_cursor_y * VGA_WIDTH + vga_cursor_x] = vga_entry(out, vga_color);
        vga_cursor_x++;
    }

    if (vga_cursor_x >= VGA_WIDTH) {
        vga_cursor_x = 0;
        vga_cursor_y++;
    }
    if (vga_cursor_y >= VGA_HEIGHT)
        vga_scroll();

    vga_update_cursor();
}

void vga_print(const char *str) {
    if (!str) return;
    while (*str)
        vga_putchar(*str++);
}

/* ── Minimal printf ────────────────────────────────────────────── */

static void print_uint64(uint64_t n, int base) {
    static const char digits[] = "0123456789abcdef";
    char buf[21];
    int  i = 0;
    if (n == 0) { vga_putchar('0'); return; }
    while (n) { buf[i++] = digits[n % (uint64_t)base]; n /= (uint64_t)base; }
    while (i--) vga_putchar(buf[i]);
}

static void print_int64(int64_t n) {
    if (n < 0) { vga_putchar('-'); n = -n; }
    print_uint64((uint64_t)n, 10);
}

void vga_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);

    while (*fmt) {
        if (*fmt != '%') { vga_putchar(*fmt++); continue; }
        fmt++; /* skip '%' */

        /* Optional 'll' length modifier */
        int is_long = 0;
        if (fmt[0] == 'l' && fmt[1] == 'l') { is_long = 1; fmt += 2; }
        else if (fmt[0] == 'l')              { is_long = 1; fmt++;    }

        switch (*fmt++) {
        case 'd': case 'i':
            print_int64(is_long ? (int64_t)va_arg(ap, long long)
                                : (int64_t)va_arg(ap, int));
            break;
        case 'u':
            print_uint64(is_long ? (uint64_t)va_arg(ap, unsigned long long)
                                 : (uint64_t)va_arg(ap, unsigned int), 10);
            break;
        case 'x': case 'X':
            print_uint64(is_long ? (uint64_t)va_arg(ap, unsigned long long)
                                 : (uint64_t)va_arg(ap, unsigned int), 16);
            break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            vga_print(s ? s : "(null)");
            break;
        }
        case 'c':
            vga_putchar((char)va_arg(ap, int));
            break;
        case '%':
            vga_putchar('%');
            break;
        default:
            vga_putchar('?');
            break;
        }
    }
    va_end(ap);
}
