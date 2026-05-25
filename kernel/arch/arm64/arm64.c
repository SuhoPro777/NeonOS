/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — ARM64 (AArch64) Arxitektura Qatlami          ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include "arm64.h"
#include <stdint.h>
#include <string.h>

void arm64_cpu_init(void)
{
    /* SCTLR_EL1: WXN, SPAN, nTWI, nTWE */
    uint64_t sctlr;
    __asm__ volatile("mrs %0, sctlr_el1" : "=r"(sctlr));
    sctlr |= (1ULL << 19);  /* WXN: write implies XN */
    sctlr |= (1ULL << 23);  /* SPAN: no PAN at EL1 */
    __asm__ volatile("msr sctlr_el1, %0" :: "r"(sctlr));
    __asm__ volatile("isb");
}

uint64_t arm64_read_cntvct(void)
{
    uint64_t val;
    __asm__ volatile("mrs %0, cntvct_el0" : "=r"(val));
    return val;
}

int arm64_rndr(uint64_t *out)
{
    /* ARMv8.5-RNG: RNDR registri */
    uint64_t val;
    int ok;
    __asm__ volatile(
        "mrs %0, s3_3_c2_c4_0\n"
        "cset %w1, ne\n"
        : "=r"(val), "=r"(ok) :: "cc");
    *out = val;
    return ok;
}

void arm64_get_cpu_info(arm64_cpu_info_t *info)
{
    if (!info) return;
    uint64_t midr;
    __asm__ volatile("mrs %0, midr_el1" : "=r"(midr));
    info->implementer  = (midr >> 24) & 0xFF;
    info->architecture = (midr >> 16) & 0xF;
    info->part_num     = (midr >> 4)  & 0xFFF;
    info->revision     = midr & 0xF;
    /* ID_AA64ISAR0: kriptografik kengaytmalar */
    uint64_t isar0;
    __asm__ volatile("mrs %0, id_aa64isar0_el1" : "=r"(isar0));
    info->has_aes  = ((isar0 >> 4)  & 0xF) >= 1;
    info->has_sha2 = ((isar0 >> 12) & 0xF) >= 1;
    info->has_sha3 = ((isar0 >> 32) & 0xF) >= 1;
}
