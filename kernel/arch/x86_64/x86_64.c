/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — x86_64 Arxitektura Qatlami                   ║
 * ║   x86_64.c — CPU-spetsifik ishlovlar                    ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "x86_64.h"
#include <stdint.h>

/* ── Model-Specific Registers ───────────────────────────────────────────────*/
static inline uint64_t rdmsr(uint32_t msr)
{
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | lo;
}

static inline void wrmsr(uint32_t msr, uint64_t val)
{
    __asm__ volatile("wrmsr" :: "c"(msr), "a"((uint32_t)val),
                     "d"((uint32_t)(val >> 32)));
}

/* ── CPUID so'rovi ───────────────────────────────────────────────────────── */
void x86_cpuid(uint32_t leaf, uint32_t *eax, uint32_t *ebx,
               uint32_t *ecx, uint32_t *edx)
{
    __asm__ volatile("cpuid"
        : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx)
        : "a"(leaf), "c"(0));
}

/* ── Neon NeonOS CPU inicializatsiyasi ──────────────────────────────────────*/
void x86_64_cpu_init(void)
{
    /* EFER: NX bit yoqish (no-execute) */
    uint64_t efer = rdmsr(0xC0000080UL);
    efer |= (1ULL << 11);  /* NXE */
    wrmsr(0xC0000080UL, efer);

    /* CR4: SMEP, SMAP, UMIP yoqish */
    uint64_t cr4;
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));
    cr4 |= (1ULL << 20);  /* SMEP: Supervisor Mode Execution Prevention */
    cr4 |= (1ULL << 21);  /* SMAP: Supervisor Mode Access Prevention */
    cr4 |= (1ULL << 11);  /* UMIP: User Mode Instruction Prevention */
    cr4 |= (1ULL << 7);   /* PGE: Page Global Enable */
    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4));

    /* FSGSBASE yoqish */
    cr4 |= (1ULL << 16);
    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4));
}

/* ── TSC (Time Stamp Counter) ────────────────────────────────────────────── */
uint64_t x86_rdtsc(void)
{
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/* ── RDRAND — Apparat tasodifiy son generatori ───────────────────────────── */
int x86_rdrand64(uint64_t *out)
{
    unsigned char ok;
    __asm__ volatile("rdrand %0; setc %1" : "=r"(*out), "=qm"(ok));
    return (int)ok;
}

/* ── Kalit registrlar holati ─────────────────────────────────────────────── */
void x86_64_get_cpu_info(x86_cpu_info_t *info)
{
    if (!info) return;
    uint32_t a, b, c, d;
    x86_cpuid(0, &a, &b, &c, &d);
    info->max_leaf = a;
    /* Vendor string */
    ((uint32_t*)info->vendor)[0] = b;
    ((uint32_t*)info->vendor)[1] = d;
    ((uint32_t*)info->vendor)[2] = c;
    info->vendor[12] = '\0';

    x86_cpuid(1, &a, &b, &c, &d);
    info->family   = (a >> 8)  & 0xF;
    info->model    = (a >> 4)  & 0xF;
    info->stepping = (a)       & 0xF;
    info->has_aes  = (c >> 25) & 1;  /* AES-NI */
    info->has_avx  = (c >> 28) & 1;
    info->has_avx2 = 0;
    /* AVX2 tekshirish */
    if (info->max_leaf >= 7) {
        x86_cpuid(7, &a, &b, &c, &d);
        info->has_avx2 = (b >> 5) & 1;
    }
}
