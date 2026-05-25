/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — NeonProf: Kernel Performance Profiler        ║
 * ║   neonprof.c — TSC-asosida aniq o'lchash               ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "neonprof.h"
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#define PROF_MAX_SAMPLES   8192
#define PROF_MAX_FUNCS     256
#define PROF_VERSION       "NeonProf 2.0"

/* ── Namuna tuzilmasi ───────────────────────────────────────────────────── */
typedef struct {
    uint64_t tsc_start;
    uint64_t tsc_end;
    uint32_t func_id;
    uint32_t cpu_id;
} prof_sample_t;

/* ── Funksiya statistikasi ──────────────────────────────────────────────── */
typedef struct {
    char     name[64];
    uint64_t total_cycles;
    uint64_t min_cycles;
    uint64_t max_cycles;
    uint64_t call_count;
    int      active;
} prof_func_t;

/* ── Global holat ───────────────────────────────────────────────────────── */
static prof_sample_t g_samples[PROF_MAX_SAMPLES];
static prof_func_t   g_funcs[PROF_MAX_FUNCS];
static int           g_sample_idx  = 0;
static int           g_func_count  = 0;
static int           g_prof_active = 0;
static uint64_t      g_tsc_freq    = 0;  /* TSC chastotasi (Hz) */

/* ── TSC o'qish ─────────────────────────────────────────────────────────── */
static inline uint64_t rdtsc_precise(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence\n\trdtsc\n\tlfence"
                     : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
}

/* ── TSC chastotasini kalibrlash ─────────────────────────────────────────── */
static uint64_t calibrate_tsc(void)
{
    /* PIT yoki HPET orqali 10ms kutish va TSC farqini o'lchash */
#ifdef __KERNEL__
    /* 10ms kutish uchun PIT kanal 0 */
    extern void pit_sleep_ms(uint32_t ms);
    uint64_t t1 = rdtsc_precise();
    pit_sleep_ms(10);
    uint64_t t2 = rdtsc_precise();
    return (t2 - t1) * 100;  /* 1 sekundga ekstrapolyatsiya */
#else
    /* User-space: taxminiy 3GHz */
    return 3000000000ULL;
#endif
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Initsializatsiya
 * ═══════════════════════════════════════════════════════════════════════════*/

void neonprof_init(void)
{
    memset(g_samples, 0, sizeof(g_samples));
    memset(g_funcs,   0, sizeof(g_funcs));
    g_sample_idx = g_func_count = 0;
    g_tsc_freq = calibrate_tsc();
    g_prof_active = 1;
    printf("[" PROF_VERSION "] Tayyorlandi. TSC chastota: ~%lluMHz\n",
           (unsigned long long)(g_tsc_freq / 1000000));
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Funksiya ro'yxatdan o'tkazish
 * ═══════════════════════════════════════════════════════════════════════════*/

int neonprof_register(const char *name)
{
    if (g_func_count >= PROF_MAX_FUNCS || !name) return -1;
    prof_func_t *f = &g_funcs[g_func_count];
    strncpy(f->name, name, sizeof(f->name) - 1);
    f->min_cycles = UINT64_MAX;
    f->max_cycles = 0;
    f->total_cycles = f->call_count = 0;
    f->active = 1;
    return g_func_count++;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * O'lchash — kirish/chiqish
 * ═══════════════════════════════════════════════════════════════════════════*/

uint64_t neonprof_enter(int func_id)
{
    if (!g_prof_active || func_id < 0 || func_id >= g_func_count)
        return 0;
    return rdtsc_precise();
}

void neonprof_exit(int func_id, uint64_t start_tsc)
{
    if (!g_prof_active || !start_tsc) return;
    uint64_t end = rdtsc_precise();
    uint64_t elapsed = end - start_tsc;

    prof_func_t *f = &g_funcs[func_id];
    f->total_cycles += elapsed;
    f->call_count++;
    if (elapsed < f->min_cycles) f->min_cycles = elapsed;
    if (elapsed > f->max_cycles) f->max_cycles = elapsed;

    /* Namuna saqlash */
    if (g_sample_idx < PROF_MAX_SAMPLES) {
        g_samples[g_sample_idx++] = (prof_sample_t){
            .tsc_start = start_tsc,
            .tsc_end   = end,
            .func_id   = (uint32_t)func_id,
        };
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Hisobot
 * ═══════════════════════════════════════════════════════════════════════════*/

static void fmt_cycles(uint64_t cycles, char *buf)
{
    if (!g_tsc_freq) { snprintf(buf, 32, "%llu cyc", (unsigned long long)cycles); return; }
    uint64_t ns = cycles * 1000000000ULL / g_tsc_freq;
    if (ns < 1000) snprintf(buf, 32, "%lluns", (unsigned long long)ns);
    else if (ns < 1000000) snprintf(buf, 32, "%.2fμs", ns / 1000.0);
    else snprintf(buf, 32, "%.3fms", ns / 1000000.0);
}

void neonprof_report(void)
{
    printf("\n╔══════════════════════════════════════════════════════════════╗\n");
    printf("║               " PROF_VERSION " Hisobot                          ║\n");
    printf("╠═════════════════╦══════════╦══════════╦══════════╦══════════╣\n");
    printf("║ Funksiya        ║ Chaqiruv ║ O'rtacha ║ Minimum  ║ Maksimum ║\n");
    printf("╠═════════════════╬══════════╬══════════╬══════════╬══════════╣\n");

    for (int i = 0; i < g_func_count; i++) {
        prof_func_t *f = &g_funcs[i];
        if (!f->active || !f->call_count) continue;
        char avg_s[32], min_s[32], max_s[32];
        fmt_cycles(f->total_cycles / f->call_count, avg_s);
        fmt_cycles(f->min_cycles, min_s);
        fmt_cycles(f->max_cycles, max_s);
        printf("║ %-15.15s ║ %8llu ║ %8s ║ %8s ║ %8s ║\n",
               f->name, (unsigned long long)f->call_count,
               avg_s, min_s, max_s);
    }
    printf("╚═════════════════╩══════════╩══════════╩══════════╩══════════╝\n\n");
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Flamegraph chiqarish (Brendan Gregg formati)
 * ═══════════════════════════════════════════════════════════════════════════*/

void neonprof_flamegraph(FILE *out)
{
    if (!out) out = stdout;
    fprintf(out, "# NeonOS Flamegraph ma'lumotlari\n");
    for (int i = 0; i < g_sample_idx; i++) {
        prof_sample_t *s = &g_samples[i];
        uint64_t elapsed = s->tsc_end - s->tsc_start;
        uint64_t samples_val = elapsed / (g_tsc_freq / 1000000 + 1) + 1;
        fprintf(out, "%s %llu\n",
                g_funcs[s->func_id].name,
                (unsigned long long)samples_val);
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Kernel syscall profiling
 * ═══════════════════════════════════════════════════════════════════════════*/

static uint64_t g_syscall_tsc[512] = {0};
static uint64_t g_syscall_total[512] = {0};
static uint64_t g_syscall_count[512] = {0};

void neonprof_syscall_enter(int nr)
{
    if (nr >= 0 && nr < 512 && g_prof_active)
        g_syscall_tsc[nr] = rdtsc_precise();
}

void neonprof_syscall_exit(int nr)
{
    if (nr < 0 || nr >= 512 || !g_syscall_tsc[nr]) return;
    uint64_t e = rdtsc_precise() - g_syscall_tsc[nr];
    g_syscall_total[nr] += e;
    g_syscall_count[nr]++;
    g_syscall_tsc[nr] = 0;
}

void neonprof_syscall_report(void)
{
    static const char *names[] = {
        "read","write","open","close","stat","fstat","lstat","poll",
        "lseek","mmap","mprotect","munmap","brk","rt_sigaction",
        "rt_sigprocmask","rt_sigreturn","ioctl","pread64","pwrite64"
    };
    printf("\n[Syscall Profili]\n");
    printf("%-20s %10s %12s %10s\n", "Syscall", "Chaqiruv", "Jami(ns)", "O'rtacha(ns)");
    for (int i = 0; i < 19; i++) {
        if (!g_syscall_count[i]) continue;
        uint64_t total_ns = g_syscall_total[i] * 1000000000ULL / (g_tsc_freq ? g_tsc_freq : 3000000000ULL);
        uint64_t avg_ns   = total_ns / g_syscall_count[i];
        printf("%-20s %10llu %12llu %10llu\n",
               names[i],
               (unsigned long long)g_syscall_count[i],
               (unsigned long long)total_ns,
               (unsigned long long)avg_ns);
    }
    printf("\n");
}
