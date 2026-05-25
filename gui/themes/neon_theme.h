#ifndef NEON_THEME_H
#define NEON_THEME_H
#include <stdint.h>
typedef struct {
    char     name[32];
    uint32_t bg_primary, bg_secondary, bg_tertiary, bg_panel;
    uint32_t fg_primary, fg_secondary, fg_disabled;
    uint32_t accent_cyan, accent_pink, accent_green;
    uint32_t accent_purple, accent_orange, accent_red;
    uint32_t border_normal, border_focus, border_active, shadow_color;
    uint32_t btn_bg, btn_hover, btn_pressed, btn_text;
    uint32_t scrollbar_track, scrollbar_thumb;
    uint32_t term_bg, term_fg, term_cursor, term_sel;
    int      border_radius, border_width;
    int      font_size_sm, font_size_md, font_size_lg, font_size_xl;
    int      spacing_sm, spacing_md, spacing_lg;
    int      glow_enabled, glow_radius;
    float    glow_intensity;
} neon_theme_t;
const neon_theme_t *neon_theme_get_active(void);
int                 neon_theme_set(const char *name);
int                 neon_theme_count(void);
const neon_theme_t *neon_theme_get_by_index(int i);
void     neon_color_unpack(uint32_t c, uint8_t*a, uint8_t*r, uint8_t*g, uint8_t*b);
uint32_t neon_color_pack(uint8_t a, uint8_t r, uint8_t g, uint8_t b);
uint32_t neon_color_blend(uint32_t src, uint32_t dst);
uint32_t neon_color_glow(uint32_t base, float intensity);
#endif
