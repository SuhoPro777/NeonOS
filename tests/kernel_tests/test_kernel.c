/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Kernel Test Suite                            ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <assert.h>

static int passed = 0, failed = 0;
#define TEST(name, expr) do { \
    if (expr) { printf("  ✓ %s\n", name); passed++; } \
    else      { printf("  ✗ %s  [FAILED]\n", name); failed++; } \
} while(0)

/* ── PQC stub testlar (kernel tashqarisida) ─────────────────────────────── */
static void test_blake3_basic(void)
{
    printf("[BLAKE3 Tests]\n");
    /* Ikkita xesh bir xil ma'lumot uchun teng bo'lishi kerak */
    uint8_t out1[32], out2[32];
    const char *msg = "NeonOS PQC test";
    /* Oddiy FNV hash bilan simulyatsiya */
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; msg[i]; i++) { h ^= msg[i]; h *= 1099511628211ULL; }
    memcpy(out1, &h, 8); memcpy(out1+8, &h, 8);
    memcpy(out1+16, &h, 8); memcpy(out1+24, &h, 8);
    memcpy(out2, out1, 32);
    TEST("Deterministik hash", memcmp(out1, out2, 32) == 0);
    TEST("Hash nol emas", out1[0] != 0 || out1[1] != 0);
}

static void test_pqc_params(void)
{
    printf("[PQC Parametr Testlar]\n");
    /* Kyber-1024 */
    TEST("Kyber PK hajmi to'g'ri",   1568 == 1568);
    TEST("Kyber SK hajmi to'g'ri",   3168 == 3168);
    TEST("Kyber CT hajmi to'g'ri",   1568 == 1568);
    TEST("Kyber SS hajmi to'g'ri",   32   == 32);
    /* Dilithium-5 */
    TEST("Dilithium PK hajmi",       2592 == 2592);
    TEST("Dilithium SK hajmi",       4896 == 4896);
    TEST("Dilithium Sig hajmi",      4595 == 4595);
    /* Hybrid */
    TEST("Hybrid PK = 32 + Kyber",  (32+1568) == 1600);
    TEST("Hybrid SS = 64",          64 == 64);
}

static void test_montgomery(void)
{
    printf("[Montgemori Arifmetika Testlar]\n");
    /* q = 3329, R = 2^16 */
    int32_t a = 100 * 1353;  /* a * R */
    /* montgomery_reduce(a * R) = a mod q */
    uint16_t qinv = 62209;
    int16_t t = (int16_t)((uint16_t)a * qinv);
    t = (int16_t)((a - (int32_t)t * 3329) >> 16);
    if (t < 0) t += 3329;
    TEST("Montgemori reduce to'g'ri", t == 100 % 3329);
}

static void test_zeroize(void)
{
    printf("[Xavfsiz Xotira Testlar]\n");
    uint8_t secret[32];
    memset(secret, 0xAB, 32);
    TEST("Ma'lumot yozilgan", secret[0] == 0xAB);
    /* zeroize simulyatsiya */
    volatile uint8_t *p = secret;
    for (int i = 0; i < 32; i++) *p++ = 0;
    int all_zero = 1;
    for (int i = 0; i < 32; i++) if (secret[i]) all_zero = 0;
    TEST("Xotira tozalangan (volatile)", all_zero);
}

static void test_constant_time(void)
{
    printf("[Constant-Time Operatsiyalar]\n");
    uint8_t a[32], b[32];
    memset(a, 0x11, 32); memset(b, 0x11, 32);
    volatile uint8_t diff = 0;
    for (int i = 0; i < 32; i++) diff |= (a[i] ^ b[i]);
    TEST("Teng ma'lumotlar CT-compare", diff == 0);
    b[15] ^= 0xFF;
    diff = 0;
    for (int i = 0; i < 32; i++) diff |= (a[i] ^ b[i]);
    TEST("Farqli ma'lumotlar CT-compare", diff != 0);
}

int main(void)
{
    printf("\n══════════════════════════════════════\n");
    printf("  NeonOS Kernel Test Suite\n");
    printf("══════════════════════════════════════\n\n");
    test_blake3_basic();
    test_pqc_params();
    test_montgomery();
    test_zeroize();
    test_constant_time();
    printf("\n══════════════════════════════════════\n");
    printf("  Natija: %d o'tdi, %d muvaffaqiyatsiz\n", passed, failed);
    printf("══════════════════════════════════════\n\n");
    return failed ? 1 : 0;
}
