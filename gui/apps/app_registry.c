/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Ilova Ishga Tushiruvchi (App Launcher)       ║
 * ║   app_registry.c — GUI ilovalar ro'yxati               ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "app_registry.h"
#include <string.h>
#include <stdio.h>

#define MAX_APPS 64

typedef struct {
    char  name[32];
    char  exec[128];
    char  icon[64];
    char  category[32];
    int   pid;      /* Ishlaydigan jarayon ID, 0 = to'xtatilgan */
} neon_app_t;

static neon_app_t g_apps[MAX_APPS];
static int        g_app_count = 0;

static const neon_app_t g_builtin_apps[] = {
    { "NeonTerm",   "/bin/nsh",            "term.png",    "System",   0 },
    { "NeonFiles",  "/usr/bin/nfiles",     "folder.png",  "System",   0 },
    { "NeonEdit",   "/usr/bin/nedit",      "edit.png",    "Office",   0 },
    { "NeonCalc",   "/usr/bin/ncalc",      "calc.png",    "Office",   0 },
    { "NetScan",    "/usr/sec/netscan",    "scan.png",    "Security", 0 },
    { "VaultMgr",   "/usr/sec/vault",      "vault.png",  "Security", 0 },
    { "PktForge",   "/usr/sec/pktforge",   "net.png",     "Security", 0 },
    { "NeonBrwsr",  "/usr/bin/nbrowser",   "web.png",     "Internet", 0 },
    { "NeonProf",   "/usr/tools/nprof",    "prof.png",    "Dev",      0 },
    { "NeonDBG",    "/usr/tools/ndbg",     "dbg.png",     "Dev",      0 },
};

void app_registry_init(void)
{
    g_app_count = 0;
    int n = sizeof(g_builtin_apps) / sizeof(g_builtin_apps[0]);
    for (int i = 0; i < n && g_app_count < MAX_APPS; i++) {
        g_apps[g_app_count++] = g_builtin_apps[i];
    }
}

int app_register(const char *name, const char *exec,
                 const char *icon, const char *cat)
{
    if (g_app_count >= MAX_APPS || !name || !exec) return -1;
    neon_app_t *a = &g_apps[g_app_count];
    strncpy(a->name,     name, sizeof(a->name)-1);
    strncpy(a->exec,     exec, sizeof(a->exec)-1);
    strncpy(a->icon,     icon ? icon : "", sizeof(a->icon)-1);
    strncpy(a->category, cat  ? cat  : "", sizeof(a->category)-1);
    a->pid = 0;
    return g_app_count++;
}

void app_list(const char *filter_cat)
{
    printf("%-16s %-30s %s\n", "Nom", "Fayl", "Kategoriya");
    printf("%-16s %-30s %s\n", "────────────────", "──────────────────────────────", "──────────");
    for (int i = 0; i < g_app_count; i++) {
        neon_app_t *a = &g_apps[i];
        if (filter_cat && strcmp(a->category, filter_cat) != 0) continue;
        printf("%-16s %-30s %s%s\n",
               a->name, a->exec, a->category,
               a->pid ? " [ishlamoqda]" : "");
    }
}

int app_launch(const char *name)
{
    for (int i = 0; i < g_app_count; i++) {
        if (strcmp(g_apps[i].name, name) == 0) {
            printf("[AppMgr] Ishga tushirilmoqda: %s -> %s\n",
                   name, g_apps[i].exec);
            /* fork/exec kernel tizimida */
            g_apps[i].pid = 1000 + i;  /* stub PID */
            return g_apps[i].pid;
        }
    }
    fprintf(stderr, "[AppMgr] Topilmadi: %s\n", name);
    return -1;
}
