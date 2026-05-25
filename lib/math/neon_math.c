/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Matematik Kutubxona (kernel freestanding)    ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#include "neon_math.h"

/* Integer square root */
uint64_t neon_isqrt(uint64_t n)
{
    if (n == 0) return 0;
    uint64_t x = n, y = (x + 1) / 2;
    while (y < x) { x = y; y = (x + n/x) / 2; }
    return x;
}

/* Integer power */
uint64_t neon_ipow(uint64_t base, uint32_t exp)
{
    uint64_t result = 1;
    while (exp > 0) {
        if (exp & 1) result *= base;
        base *= base; exp >>= 1;
    }
    return result;
}

/* GCD */
uint64_t neon_gcd(uint64_t a, uint64_t b)
{
    while (b) { uint64_t t = b; b = a % b; a = t; }
    return a;
}

/* Modular exponentiation: base^exp mod m */
uint64_t neon_modpow(uint64_t base, uint64_t exp, uint64_t m)
{
    if (m == 1) return 0;
    uint64_t result = 1;
    base %= m;
    while (exp > 0) {
        if (exp & 1) result = result * base % m;
        exp >>= 1;
        base = base * base % m;
    }
    return result;
}

/* Clamp */
int64_t neon_clamp(int64_t v, int64_t lo, int64_t hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

/* Absolute value */
int64_t neon_abs64(int64_t v) { return v < 0 ? -v : v; }

/* Log2 floor */
int neon_log2(uint64_t n)
{
    if (n == 0) return -1;
    int r = 0;
    while (n >>= 1) r++;
    return r;
}

/* Primlik tekshiruvi (Miller-Rabin, deterministik <= 3,317,044,064,679,887,385,961,981) */
static uint64_t mulmod(uint64_t a, uint64_t b, uint64_t m)
{
    uint64_t res = 0;
    a %= m;
    while (b > 0) {
        if (b & 1) res = (res + a) % m;
        a = (2 * a) % m;
        b >>= 1;
    }
    return res;
}

int neon_is_prime(uint64_t n)
{
    if (n < 2) return 0;
    if (n == 2 || n == 3 || n == 5 || n == 7) return 1;
    if (n % 2 == 0 || n % 3 == 0) return 0;
    uint64_t d = n - 1; int r = 0;
    while (d % 2 == 0) { d /= 2; r++; }
    static const uint64_t witnesses[] = {2,3,5,7,11,13,17,19,23,29,31,37};
    for (int i = 0; i < 12; i++) {
        uint64_t a = witnesses[i];
        if (a >= n) continue;
        uint64_t x = neon_modpow(a, d, n);
        if (x == 1 || x == n-1) continue;
        int composite = 1;
        for (int j = 0; j < r-1; j++) {
            x = mulmod(x, x, n);
            if (x == n-1) { composite = 0; break; }
        }
        if (composite) return 0;
    }
    return 1;
}
