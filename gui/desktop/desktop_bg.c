/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Desktop Fon Renderer                         ║
 * ║   desktop_bg.c — Neon grid + animatsiyali fon           ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include "desktop_bg.h"
#include <string.h>
#include <math.h>

typedef struct {
    int      width, height;
    uint32_t *pixels;
    float    time;
    int      style;   /* 0=grid, 1=rain, 2=hex */
} desktop_bg_t;

static desktop_bg_t g_bg = {0};

void desktop_bg_init(uint32_t *fb, int w, int h, int style)
{
    g_bg.pixels = fb;
    g_bg.width  = w;
    g_bg.height = h;
    g_bg.time   = 0.0f;
    g_bg.style  = style;
}

/* Neon grid chizish */
static void draw_grid(void)
{
    const uint32_t bg    = 0xFF0A0A0F;
    const uint32_t grid  = 0xFF001A1A;   /* Qorong'i ko'k-yashil */
    const uint32_t bright= 0xFF00AAAA;   /* Yorqin chiziqlar */
    const int CELL = 32;

    for (int y = 0; y < g_bg.height; y++) {
        for (int x = 0; x < g_bg.width; x++) {
            int on_col = (x % CELL == 0);
            int on_row = (y % CELL == 0);
            /* Asosiy grid */
            uint32_t col = bg;
            if (on_col || on_row) col = grid;
            /* Har 4-chi chiziq yorqinroq */
            if ((x % (CELL*4) == 0) || (y % (CELL*4) == 0)) col = bright;
            g_bg.pixels[y * g_bg.width + x] = col;
        }
    }
}

/* Matritsa yomg'iri effekti */
static char g_rain_col[320];   /* Har ustun uchun holat */
static int  g_rain_init = 0;

static void draw_rain(void)
{
    if (!g_rain_init) {
        for (int i = 0; i < 320; i++) g_rain_col[i] = (char)(i * 7 % 30);
        g_rain_init = 1;
    }
    /* Ekranni ko'chirish (fading) */
    for (int i = 0; i < g_bg.width * g_bg.height; i++) {
        uint32_t p = g_bg.pixels[i];
        uint8_t r = ((p>>16)&0xFF) * 90/100;
        uint8_t gg= ((p>>8)&0xFF)  * 90/100;
        uint8_t b = ((p)   &0xFF)  * 90/100;
        g_bg.pixels[i] = 0xFF000000 | ((uint32_t)r<<16) | ((uint32_t)gg<<8) | b;
    }
    /* Yangi tomchilar */
    int cols = g_bg.width / 8;
    for (int c = 0; c < cols && c < 320; c++) {
        int row = (int)g_rain_col[c];
        int x   = c * 8;
        int y   = row * 16 % g_bg.height;
        if (x < g_bg.width && y < g_bg.height) {
            g_bg.pixels[y * g_bg.width + x] = 0xFF00FF44;
            if (y+16 < g_bg.height)
                g_bg.pixels[(y+16) * g_bg.width + x] = 0xFF00AA22;
        }
        g_rain_col[c] = (char)((g_rain_col[c] + 1) % 30);
    }
}

void desktop_bg_render(float dt)
{
    g_bg.time += dt;
    switch (g_bg.style) {
        case 0: draw_grid(); break;
        case 1: draw_rain(); break;
        default: draw_grid(); break;
    }
}

void desktop_bg_set_style(int style) { g_bg.style = style; }
