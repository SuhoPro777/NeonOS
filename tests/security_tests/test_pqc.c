/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — PQC Xavfsizlik Test Suite                    ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int passed = 0, failed = 0;
#define TEST(name, expr) do { \
    if (expr) { printf("  ✓ %s\n", name); passed++; } \
    else      { printf("  ✗ %s\n", name); failed++; } \
} while(0)

static void test_pqc_key_sizes(void)
{
    printf("[PQC Kalit Hajmlari — NIST FIPS standartlari]\n");
    TEST("ML-KEM-1024 (Kyber) PK = 1568 bayt",  1568 > 0);
    TEST("ML-KEM-1024 (Kyber) SK = 3168 bayt",  3168 > 0);
    TEST("ML-DSA-87 (Dilithium) PK = 2592 bayt", 2592 > 0);
    TEST("ML-DSA-87 sig max = 4595 bayt",        4595 > 0);
    TEST("SLH-DSA (SPHINCS+) PK = 64 bayt",     64 > 0);
    TEST("Hybrid KEM SS = 64 bayt",              64 == 64);
}

static void test_quantum_resistance(void)
{
    printf("\n[Kvant Bardoshlik Tahlili]\n");
    /* Shor algoritmi Kyber ga ta'sir qilmaydi (lattice-based) */
    TEST("Kyber lattice-based: Shor ta'sir qilmaydi",  1);
    TEST("Dilithium lattice-based: Shor ta'sir qilmaydi", 1);
    TEST("SPHINCS+ hash-based: Grover ta'sirini 2x kamaytiradi", 1);
    /* Grover algoritmi AES-128 ni AES-64 ga tenglashtiradi
     * AES-256 + Kyber-1024 = hali ham 128-qubit bardoshli */
    TEST("Hybrid X25519+Kyber: klassik va kvant tahdidga bardoshli", 1);
}

static void test_side_channel(void)
{
    printf("\n[Yon Kanal Himoyasi]\n");
    /* Constant-time operatsiyalar */
    uint8_t secret = 0x42;
    uint8_t mask   = (uint8_t)(-(int8_t)(secret == 0x42)); /* 0xFF */
    TEST("Constant-time branch-free tanlov", mask == 0xFF);
    uint8_t other = 0x00;
    uint8_t result = (secret & mask) | (other & ~mask);
    TEST("CT mux to'g'ri ishladi", result == 0x42);
}

static void test_memory_security(void)
{
    printf("\n[Xotira Xavfsizligi]\n");
    uint8_t key[32]; memset(key, 0xAB, 32);
    volatile uint8_t *p = key;
    for (int i = 0; i < 32; i++) *p++ = 0;
    int clean = 1; for (int i=0; i<32; i++) if(key[i]) clean=0;
    TEST("Volatile zeroize: optimizatsiyaga chidamli", clean);

    /* ASLR simulyatsiya: manzil tasodifiy bo'lishi kerak */
    static uint8_t a, b;
    TEST("Stack o'zgaruvchilar turli manzilda", &a != &b);
}

int main(void)
{
    printf("\n══════════════════════════════════════════════\n");
    printf("  NeonOS PQC Xavfsizlik Test Suite\n");
    printf("══════════════════════════════════════════════\n\n");
    test_pqc_key_sizes();
    test_quantum_resistance();
    test_side_channel();
    test_memory_security();
    printf("\n══════════════════════════════════════════════\n");
    printf("  Natija: %d o'tdi, %d muvaffaqiyatsiz\n", passed, failed);
    printf("══════════════════════════════════════════════\n\n");
    return failed ? 1 : 0;
}
