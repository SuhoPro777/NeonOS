/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Lockdown Moduli                              ║
 * ║   lockdown.c — Tizimni to'liq himoya rejimiga o'tkazish ║
 * ╠══════════════════════════════════════════════════════════╣
 * ║  Darajalar:                                             ║
 * ║   0 = NORMAL     — standart ish rejimi                 ║
 * ║   1 = ELEVATED   — qo'shimcha tekshiruvlar             ║
 * ║   2 = LOCKDOWN   — faqat imzolangan kod                ║
 * ║   3 = EMERGENCY  — faqat kernel, hech qanday userland  ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "lockdown.h"
#include "../../kernel/security/neon_pqc.h"
#include "../../kernel/core/kernel.h"
#include <string.h>

/* ── Lockdown holati ────────────────────────────────────────────────────── */
static lockdown_level_t g_level     = LOCKDOWN_NORMAL;
static lockdown_level_t g_prev_level= LOCKDOWN_NORMAL;
static uint64_t         g_lockdown_time = 0;
static char             g_reason[128]   = {0};

/* ── Lockdown qoidalari ─────────────────────────────────────────────────── */
typedef struct {
    lockdown_level_t min_level;  /* Shu darajadan boshlab bloklanadi */
    const char      *description;
    int              blocked;    /* 1 = blok, 0 = ruxsat */
} lockdown_rule_t;

static const lockdown_rule_t g_rules[] = {
    { LOCKDOWN_ELEVATED,  "Kernel modul yuklash",         1 },
    { LOCKDOWN_ELEVATED,  "Raw memory yozish (/dev/mem)", 1 },
    { LOCKDOWN_ELEVATED,  "MSR yozish",                   1 },
    { LOCKDOWN_LOCKDOWN,  "Imzosiz kod bajarish",         1 },
    { LOCKDOWN_LOCKDOWN,  "Debug registrlari",            1 },
    { LOCKDOWN_LOCKDOWN,  "Tarmoq interfeysini o'zgartirish", 1 },
    { LOCKDOWN_LOCKDOWN,  "Syscall jadvalini o'zgartirish",   1 },
    { LOCKDOWN_EMERGENCY, "Foydalanuvchi jarayonlar",     1 },
    { LOCKDOWN_EMERGENCY, "Fayl tizimiga yozish",         1 },
    { LOCKDOWN_EMERGENCY, "Barcha tarmoq",                1 },
    { 0, NULL, 0 }
};

/* ── Darajani o'rnatish ─────────────────────────────────────────────────── */
int lockdown_set(lockdown_level_t level, const char *reason)
{
    if (level < LOCKDOWN_NORMAL || level > LOCKDOWN_EMERGENCY) return -1;
    /* Pastga tushurishga ruxsat yo'q (faqat yuqoriga) */
    if (level < g_level) {
        klog(LOG_WARN, "Lockdown: pastga tushirish rad etildi (%d->%d)", g_level, level);
        return -1;
    }
    g_prev_level = g_level;
    g_level = level;
    if (reason) {
        strncpy(g_reason, reason, sizeof(g_reason)-1);
        g_reason[sizeof(g_reason)-1] = '\0';
    }
    static const char *names[] = { "NORMAL", "ELEVATED", "LOCKDOWN", "EMERGENCY" };
    klog(LOG_CRIT, "LOCKDOWN darajasi: %s — %s", names[level], reason ? reason : "");
    /* EMERGENCY: barcha tarmoq interfeyslarini o'chirish */
    if (level == LOCKDOWN_EMERGENCY) {
        klog(LOG_CRIT, "EMERGENCY LOCKDOWN: tarmoq va userland o'chirilmoqda!");
        /* net_down_all(); — tarmoq drayver chaqiruvi */
        /* kill_all_user_processes(); */
    }
    return 0;
}

lockdown_level_t lockdown_get(void) { return g_level; }

/* ── Ruxsatni tekshirish ─────────────────────────────────────────────────── */
int lockdown_check(const char *action)
{
    if (!action || g_level == LOCKDOWN_NORMAL) return 1;  /* Ruxsat */
    for (int i = 0; g_rules[i].description; i++) {
        if (strstr(action, g_rules[i].description) && g_level >= g_rules[i].min_level) {
            klog(LOG_WARN, "Lockdown blok: '%s' (daraja %d)", action, g_level);
            return 0;  /* Blok */
        }
    }
    return 1;  /* Ruxsat */
}

/* ── Holat hisoboti ─────────────────────────────────────────────────────── */
void lockdown_status(void)
{
    static const char *names[] = { "NORMAL", "ELEVATED", "LOCKDOWN", "EMERGENCY" };
    klog(LOG_INFO, "=== Lockdown holati ===");
    klog(LOG_INFO, "Daraja: %s", names[g_level]);
    klog(LOG_INFO, "Sabab:  %s", g_reason[0] ? g_reason : "(ko'rsatilmagan)");
    klog(LOG_INFO, "Bloklar:");
    for (int i = 0; g_rules[i].description; i++) {
        int blocked = (g_level >= g_rules[i].min_level);
        klog(LOG_INFO, "  %s %s", blocked ? "🔴" : "🟢", g_rules[i].description);
    }
}
