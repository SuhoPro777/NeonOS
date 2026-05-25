/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Hotkey Daemon                                ║
 * ║   hotkeys.c — Global klaviatura qisqartmalari          ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "hotkeys.h"
#include <string.h>
#include <stdio.h>

#define MAX_HOTKEYS 128

typedef struct {
    uint32_t    modifiers;   /* CTRL, ALT, SHIFT, SUPER */
    uint32_t    keycode;
    hk_callback cb;
    void       *userdata;
    char        description[64];
    int         active;
} hotkey_entry_t;

static hotkey_entry_t g_hotkeys[MAX_HOTKEYS];
static int            g_hk_count = 0;

/* ── Modifikator belgilari ──────────────────────────────────────────────── */
#define HK_CTRL    (1u << 0)
#define HK_ALT     (1u << 1)
#define HK_SHIFT   (1u << 2)
#define HK_SUPER   (1u << 3)  /* Windows/Meta tugmasi */

/* ── Ro'yxatdan o'tkazish ────────────────────────────────────────────────── */
int hotkey_register(uint32_t mods, uint32_t key, hk_callback cb,
                    void *ud, const char *desc)
{
    if (g_hk_count >= MAX_HOTKEYS || !cb) return -1;
    hotkey_entry_t *h = &g_hotkeys[g_hk_count];
    h->modifiers = mods;
    h->keycode   = key;
    h->cb        = cb;
    h->userdata  = ud;
    h->active    = 1;
    if (desc) {
        strncpy(h->description, desc, sizeof(h->description) - 1);
        h->description[sizeof(h->description)-1] = '\0';
    }
    return g_hk_count++;
}

/* ── Voqea qayta ishlash ─────────────────────────────────────────────────── */
int hotkey_dispatch(uint32_t mods, uint32_t key)
{
    for (int i = 0; i < g_hk_count; i++) {
        hotkey_entry_t *h = &g_hotkeys[i];
        if (h->active && h->modifiers == mods && h->keycode == key) {
            h->cb(mods, key, h->userdata);
            return 1;
        }
    }
    return 0;
}

/* ── Ro'yxat ─────────────────────────────────────────────────────────────── */
void hotkey_list(void)
{
    printf("%-30s  %s\n", "Qisqartma", "Tavsif");
    printf("%-30s  %s\n", "──────────────────────────────", "──────────────────────────");
    for (int i = 0; i < g_hk_count; i++) {
        if (!g_hotkeys[i].active) continue;
        char combo[64] = {0};
        uint32_t m = g_hotkeys[i].modifiers;
        if (m & HK_CTRL)  strcat(combo, "Ctrl+");
        if (m & HK_ALT)   strcat(combo, "Alt+");
        if (m & HK_SHIFT) strcat(combo, "Shift+");
        if (m & HK_SUPER) strcat(combo, "Super+");
        char kbuf[8]; snprintf(kbuf, sizeof(kbuf), "%c", (char)g_hotkeys[i].keycode);
        strcat(combo, kbuf);
        printf("%-30s  %s\n", combo, g_hotkeys[i].description);
    }
}

/* ── O'chirish ───────────────────────────────────────────────────────────── */
void hotkey_unregister(int id)
{
    if (id >= 0 && id < g_hk_count)
        g_hotkeys[id].active = 0;
}
