#ifndef NEON_MATH_H
#define NEON_MATH_H
#include <stdint.h>
uint64_t neon_isqrt(uint64_t n);
uint64_t neon_ipow(uint64_t base, uint32_t exp);
uint64_t neon_gcd(uint64_t a, uint64_t b);
uint64_t neon_modpow(uint64_t base, uint64_t exp, uint64_t m);
int64_t  neon_clamp(int64_t v, int64_t lo, int64_t hi);
int64_t  neon_abs64(int64_t v);
int      neon_log2(uint64_t n);
int      neon_is_prime(uint64_t n);
#endif
