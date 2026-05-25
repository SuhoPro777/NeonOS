#ifndef NEON_ARM64_H
#define NEON_ARM64_H
#include <stdint.h>
typedef struct {
    uint8_t  implementer, architecture, revision;
    uint16_t part_num;
    int      has_aes, has_sha2, has_sha3;
} arm64_cpu_info_t;
void    arm64_cpu_init(void);
uint64_t arm64_read_cntvct(void);
int     arm64_rndr(uint64_t *out);
void    arm64_get_cpu_info(arm64_cpu_info_t *info);
#endif
