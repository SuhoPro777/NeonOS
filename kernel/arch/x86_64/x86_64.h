#ifndef NEON_X86_64_H
#define NEON_X86_64_H
#include <stdint.h>
typedef struct {
    char     vendor[13];
    uint32_t max_leaf;
    uint8_t  family, model, stepping;
    int      has_aes, has_avx, has_avx2;
} x86_cpu_info_t;
void    x86_64_cpu_init(void);
void    x86_cpuid(uint32_t leaf, uint32_t *eax, uint32_t *ebx,
                  uint32_t *ecx, uint32_t *edx);
uint64_t x86_rdtsc(void);
int     x86_rdrand64(uint64_t *out);
void    x86_64_get_cpu_info(x86_cpu_info_t *info);
#endif
