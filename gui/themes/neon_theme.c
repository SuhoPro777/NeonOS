/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — GUI Tema Tizimi                              ║
 * ║   neon_theme.c — Neon/Cyberpunk ranglari               ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "neon_theme.h"
#include <string.h>

/* ── Asosiy NeonOS Cyberpunk Temasi ─────────────────────────────────────── */
static const neon_theme_t THEME_NEON_DARK = {
    .name            = "NeonDark",
    /* Asosiy ranglar */
    .bg_primary      = 0xFF0A0A0F,   /* Qora-binafsha */
    .bg_secondary    = 0xFF12121A,   /* Biroz yorug' */
    .bg_tertiary     = 0xFF1A1A24,
    .bg_panel        = 0xFF0D0D14,
    /* Matn */
    .fg_primary      = 0xFFE0E0FF,   /* Sovuq oq */
    .fg_secondary    = 0xFF9090B0,
    .fg_disabled     = 0xFF404060,
    /* Neon aksent ranglar */
    .accent_cyan     = 0xFF00FFFF,   /* Asosiy neon ko'k */
    .accent_pink     = 0xFFFF00AA,   /* Neon pushti */
    .accent_green    = 0xFF00FF88,   /* Neon yashil */
    .accent_purple   = 0xFFAA00FF,   /* Neon binafsha */
    .accent_orange   = 0xFFFF6600,   /* Ogohlantirish */
    .accent_red      = 0xFFFF2244,   /* Xato */
    /* UI elementlar */
    .border_normal   = 0xFF00CCCC,
    .border_focus    = 0xFF00FFFF,
    .border_active   = 0xFFFF00AA,
    .shadow_color    = 0x800A0A1F,
    /* Tugmalar */
    .btn_bg          = 0xFF1A1A2E,
    .btn_hover       = 0xFF252540,
    .btn_pressed     = 0xFF0D0D20,
    .btn_text        = 0xFF00FFFF,
    /* Scrollbar */
    .scrollbar_track = 0xFF0D0D14,
    .scrollbar_thumb = 0xFF00CCCC,
    /* Terminal */
    .term_bg         = 0xFF060609,
    .term_fg         = 0xFF00FF88,
    .term_cursor     = 0xFF00FFFF,
    .term_sel        = 0xFF1A3040,
    /* O'lchamlar */
    .border_radius   = 4,
    .border_width    = 1,
    .font_size_sm    = 11,
    .font_size_md    = 13,
    .font_size_lg    = 16,
    .font_size_xl    = 24,
    .spacing_sm      = 4,
    .spacing_md      = 8,
    .spacing_lg      = 16,
    /* Neon glow effekti */
    .glow_enabled    = 1,
    .glow_radius     = 8,
    .glow_intensity  = 0.7f,
};

static const neon_theme_t THEME_MATRIX = {
    .name            = "Matrix",
    .bg_primary      = 0xFF000800,
    .bg_secondary    = 0xFF001000,
    .bg_tertiary     = 0xFF001800,
    .bg_panel        = 0xFF000A00,
    .fg_primary      = 0xFF00FF00,
    .fg_secondary    = 0xFF008800,
    .fg_disabled     = 0xFF004400,
    .accent_cyan     = 0xFF00FF88,
    .accent_pink     = 0xFF88FF00,
    .accent_green    = 0xFF00FF00,
    .accent_purple   = 0xFF00AA44,
    .accent_orange   = 0xFF88FF44,
    .accent_red      = 0xFF00FF44,
    .border_normal   = 0xFF00AA00,
    .border_focus    = 0xFF00FF00,
    .border_active   = 0xFF00FF88,
    .btn_bg          = 0xFF001800,
    .btn_hover       = 0xFF002A00,
    .btn_pressed     = 0xFF000D00,
    .btn_text        = 0xFF00FF00,
    .term_bg         = 0xFF000500,
    .term_fg         = 0xFF00FF00,
    .term_cursor     = 0xFF00FF00,
    .glow_enabled    = 1,
    .glow_radius     = 6,
    .glow_intensity  = 0.9f,
    .border_radius   = 2,
    .border_width    = 1,
    .font_size_sm=11, .font_size_md=13, .font_size_lg=16, .font_size_xl=24,
    .spacing_sm=4, .spacing_md=8, .spacing_lg=16,
};

static const neon_theme_t THEME_BLOOD = {
    .name            = "BloodMoon",
    .bg_primary      = 0xFF0A0000,
    .bg_secondary    = 0xFF140000,
    .bg_tertiary     = 0xFF1A0800,
    .bg_panel        = 0xFF0D0000,
    .fg_primary      = 0xFFFFE0E0,
    .fg_secondary    = 0xFFAA7070,
    .fg_disabled     = 0xFF604040,
    .accent_cyan     = 0xFFFF4444,
    .accent_pink     = 0xFFFF0066,
    .accent_green    = 0xFFFF8800,
    .accent_purple   = 0xFFAA0033,
    .accent_orange   = 0xFFFF4400,
    .accent_red      = 0xFFFF0000,
    .border_normal   = 0xFFCC0000,
    .border_focus    = 0xFFFF2222,
    .border_active   = 0xFFFF6600,
    .btn_bg          = 0xFF200000,
    .btn_hover       = 0xFF300000,
    .btn_pressed     = 0xFF150000,
    .btn_text        = 0xFFFF4444,
    .term_bg         = 0xFF080000,
    .term_fg         = 0xFFFF4444,
    .term_cursor     = 0xFFFF0000,
    .glow_enabled    = 1,
    .glow_radius     = 10,
    .glow_intensity  = 0.8f,
    .border_radius   = 4,
    .border_width    = 1,
    .font_size_sm=11, .font_size_md=13, .font_size_lg=16, .font_size_xl=24,
    .spacing_sm=4, .spacing_md=8, .spacing_lg=16,
};

/* ── Tema ro'yxati ──────────────────────────────────────────────────────── */
static const neon_theme_t *g_themes[] = {
    &THEME_NEON_DARK,
    &THEME_MATRIX,
    &THEME_BLOOD,
    NULL
};

static const neon_theme_t *g_active_theme = &THEME_NEON_DARK;

/* ── API ─────────────────────────────────────────────────────────────────── */

const neon_theme_t *neon_theme_get_active(void)
{
    return g_active_theme;
}

int neon_theme_set(const char *name)
{
    for (int i = 0; g_themes[i]; i++) {
        if (strcmp(g_themes[i]->name, name) == 0) {
            g_active_theme = g_themes[i];
            return 0;
        }
    }
    return -1;
}

int neon_theme_count(void)
{
    int n = 0;
    while (g_themes[n]) n++;
    return n;
}

const neon_theme_t *neon_theme_get_by_index(int i)
{
    int n = neon_theme_count();
    if (i < 0 || i >= n) return NULL;
    return g_themes[i];
}

/* Rang komponentlari */
void neon_color_unpack(uint32_t color, uint8_t *a, uint8_t *r, uint8_t *g, uint8_t *b)
{
    *a = (color >> 24) & 0xFF;
    *r = (color >> 16) & 0xFF;
    *g = (color >>  8) & 0xFF;
    *b = (color      ) & 0xFF;
}

uint32_t neon_color_pack(uint8_t a, uint8_t r, uint8_t g, uint8_t b)
{
    return ((uint32_t)a << 24) | ((uint32_t)r << 16) |
           ((uint32_t)g << 8) | (uint32_t)b;
}

/* Alpha blend: src ustiga dst qo'yish */
uint32_t neon_color_blend(uint32_t src, uint32_t dst)
{
    uint8_t sa, sr, sg, sb, da, dr, dg, db;
    neon_color_unpack(src, &sa, &sr, &sg, &sb);
    neon_color_unpack(dst, &da, &dr, &dg, &db);
    uint8_t out_a = sa + (uint8_t)(da * (255 - sa) / 255);
    if (out_a == 0) return 0;
    uint8_t out_r = (uint8_t)((sr * sa + dr * da * (255-sa) / 255) / out_a);
    uint8_t out_g = (uint8_t)((sg * sa + dg * da * (255-sa) / 255) / out_a);
    uint8_t out_b = (uint8_t)((sb * sa + db * da * (255-sa) / 255) / out_a);
    return neon_color_pack(out_a, out_r, out_g, out_b);
}

/* Neon glow rangini hisoblash */
uint32_t neon_color_glow(uint32_t base_color, float intensity)
{
    uint8_t a, r, g, b;
    neon_color_unpack(base_color, &a, &r, &g, &b);
    /* Yorqinlikni oshirish, to'yinganlikni saqlash */
    float fi = intensity > 1.0f ? 1.0f : (intensity < 0.0f ? 0.0f : intensity);
    r = (uint8_t)(r + (255 - r) * fi * 0.3f);
    g = (uint8_t)(g + (255 - g) * fi * 0.3f);
    b = (uint8_t)(b + (255 - b) * fi * 0.3f);
    return neon_color_pack((uint8_t)(a * 0.6f), r, g, b);
}
