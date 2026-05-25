/*
 * widgets/sysmon.c — NeonOS System Monitor
 *
 * /proc/stat   → CPU %
 * /proc/meminfo → RAM %
 * /proc/net/dev → Network MB/s
 * /sys/class/power_supply → Battery %
 */

#include "sysmon.h"
#include "../neon_desktop.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ─────────────────────────────────────────────────
 *  CPU  (/proc/stat)
 * ───────────────────────────────────────────────── */
static unsigned long long prev_idle  = 0;
static unsigned long long prev_total = 0;

static float read_cpu_pct(void) {
    FILE *f = fopen("/proc/stat", "r");
    if (!f) return 0.0f;

    unsigned long long user, nice, sys, idle, iowait, irq, softirq, steal;
    fscanf(f, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
           &user, &nice, &sys, &idle, &iowait, &irq, &softirq, &steal);
    fclose(f);

    unsigned long long total = user + nice + sys + idle + iowait + irq + softirq + steal;
    unsigned long long d_idle  = idle  - prev_idle;
    unsigned long long d_total = total - prev_total;

    prev_idle  = idle;
    prev_total = total;

    if (d_total == 0) return 0.0f;
    return (float)(d_total - d_idle) / (float)d_total * 100.0f;
}

/* ─────────────────────────────────────────────────
 *  RAM  (/proc/meminfo)
 * ───────────────────────────────────────────────── */
static float read_ram_pct(void) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return 0.0f;

    unsigned long total = 0, available = 0;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "MemTotal:", 9) == 0)
            sscanf(line + 9, " %lu", &total);
        else if (strncmp(line, "MemAvailable:", 13) == 0)
            sscanf(line + 13, " %lu", &available);
    }
    fclose(f);

    if (total == 0) return 0.0f;
    return (float)(total - available) / (float)total * 100.0f;
}

/* ─────────────────────────────────────────────────
 *  NETWORK  (/proc/net/dev)
 * ───────────────────────────────────────────────── */
static unsigned long long prev_rx = 0, prev_tx = 0;

static float read_net_mbps(void) {
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return 0.0f;

    char line[256];
    /* Skip 2 header lines */
    fgets(line, sizeof(line), f);
    fgets(line, sizeof(line), f);

    unsigned long long rx_total = 0, tx_total = 0;
    while (fgets(line, sizeof(line), f)) {
        /* Skip loopback */
        if (strstr(line, "lo:")) continue;
        char iface[32];
        unsigned long long rx, tx;
        /* format: iface: rx_bytes ... tx_bytes ... */
        if (sscanf(line, " %31[^:]: %llu %*u %*u %*u %*u %*u %*u %*u %llu",
                   iface, &rx, &tx) == 3) {
            rx_total += rx;
            tx_total += tx;
        }
    }
    fclose(f);

    unsigned long long delta = (rx_total + tx_total) - (prev_rx + prev_tx);
    prev_rx = rx_total;
    prev_tx = tx_total;

    /* bytes/sec → MB/s */
    float mbps = (float)delta / (1024.0f * 1024.0f);
    /* Normalize to percentage (assume 100 MB/s max) */
    float pct = mbps / 100.0f * 100.0f;
    if (pct > 100.0f) pct = 100.0f;
    return pct;
}

/* ─────────────────────────────────────────────────
 *  BATTERY  (/sys/class/power_supply)
 * ───────────────────────────────────────────────── */
static uint32_t read_bat_pct(bool *charging) {
    /* Try BAT0 then BAT1 */
    const char *paths[] = {
        "/sys/class/power_supply/BAT0/capacity",
        "/sys/class/power_supply/BAT1/capacity",
    };
    const char *stat_paths[] = {
        "/sys/class/power_supply/BAT0/status",
        "/sys/class/power_supply/BAT1/status",
    };

    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(paths[i], "r");
        if (!f) continue;
        uint32_t pct = 100;
        fscanf(f, "%u", &pct);
        fclose(f);

        if (charging) {
            *charging = false;
            FILE *sf = fopen(stat_paths[i], "r");
            if (sf) {
                char status[32];
                fscanf(sf, "%31s", status);
                fclose(sf);
                *charging = (strcmp(status, "Charging") == 0);
            }
        }
        return pct;
    }

    /* No battery (desktop) */
    if (charging) *charging = false;
    return 100;
}

/* ─────────────────────────────────────────────────
 *  UPTIME + PROCESS COUNT
 * ───────────────────────────────────────────────── */
static uint32_t read_uptime(void) {
    FILE *f = fopen("/proc/uptime", "r");
    if (!f) return 0;
    double up;
    fscanf(f, "%lf", &up);
    fclose(f);
    return (uint32_t)up;
}

static uint32_t read_proc_count(void) {
    FILE *f = popen("ls /proc | grep -c '^[0-9]'", "r");
    if (!f) return 0;
    uint32_t n = 0;
    fscanf(f, "%u", &n);
    pclose(f);
    return n;
}

/* ─────────────────────────────────────────────────
 *  PUBLIC: UPDATE
 * ───────────────────────────────────────────────── */
void sysmon_update(SysMetrics *m) {
    if (!m) return;
    m->cpu_pct       = read_cpu_pct();
    m->ram_pct       = read_ram_pct();
    m->net_pct       = read_net_mbps();
    m->bat_pct       = read_bat_pct(&m->bat_charging);
    m->uptime_secs   = read_uptime();
    m->process_count = read_proc_count();
}
