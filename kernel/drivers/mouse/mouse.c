/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — PS/2 Mouse Driver                            ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include "mouse.h"
#include <stdint.h>

#define MOUSE_PORT      0x60
#define MOUSE_STATUS    0x64
#define MOUSE_CMD       0x64
#define MOUSE_ENABLE    0xA8
#define MOUSE_ACK       0xFA
#define MOUSE_RESET     0xFF
#define MOUSE_DEFAULTS  0xF6
#define MOUSE_STREAM    0xF4

static volatile int    g_mouse_x = 0, g_mouse_y = 0;
static volatile uint8_t g_buttons = 0;
static uint8_t g_packet[3];
static int     g_packet_idx = 0;

static void mouse_wait_write(void)
{
    int timeout = 100000;
    while (timeout-- && (cpu_inb(MOUSE_STATUS) & 0x02));
}

static void mouse_wait_read(void)
{
    int timeout = 100000;
    while (timeout-- && !(cpu_inb(MOUSE_STATUS) & 0x01));
}

static void mouse_write(uint8_t data)
{
    mouse_wait_write();
    cpu_outb(MOUSE_CMD, 0xD4);
    mouse_wait_write();
    cpu_outb(MOUSE_PORT, data);
}

static uint8_t mouse_read(void)
{
    mouse_wait_read();
    return cpu_inb(MOUSE_PORT);
}

void mouse_init(void)
{
    mouse_wait_write();
    cpu_outb(MOUSE_CMD, MOUSE_ENABLE);
    mouse_write(MOUSE_RESET);
    mouse_read(); /* ACK */
    mouse_read(); /* 0xAA */
    mouse_write(MOUSE_DEFAULTS);
    mouse_read();
    mouse_write(MOUSE_STREAM);
    mouse_read();
}

void mouse_handler(void)
{
    uint8_t byte = cpu_inb(MOUSE_PORT);
    g_packet[g_packet_idx++] = byte;
    if (g_packet_idx == 3) {
        g_packet_idx = 0;
        g_buttons = g_packet[0] & 0x07;
        int dx = (int)(int8_t)g_packet[1];
        int dy = -(int)(int8_t)g_packet[2];
        g_mouse_x += dx;
        g_mouse_y += dy;
        if (g_mouse_x < 0) g_mouse_x = 0;
        if (g_mouse_y < 0) g_mouse_y = 0;
    }
}

void mouse_get_pos(int *x, int *y) { *x = g_mouse_x; *y = g_mouse_y; }
uint8_t mouse_get_buttons(void) { return g_buttons; }

/* cpu_inb forward declaration */
extern uint8_t cpu_inb(uint16_t port);
extern void    cpu_outb(uint16_t port, uint8_t val);
