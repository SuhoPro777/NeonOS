/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — Neon Standart Kutubxona                      ║
 * ║   neon_std.h — Umumiy turdagi yordamchi funksiyalar     ║
 * ╚══════════════════════════════════════════════════════════╝
 */
#ifndef NEON_STD_H
#define NEON_STD_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Konteynerlar */
typedef struct { void *data; size_t len, cap; size_t elem_size; } neon_vec_t;
int    neon_vec_init(neon_vec_t *v, size_t elem_size, size_t initial_cap);
int    neon_vec_push(neon_vec_t *v, const void *elem);
void  *neon_vec_get(const neon_vec_t *v, size_t idx);
void   neon_vec_free(neon_vec_t *v);

/* Xash jadval */
typedef struct { uint64_t key; void *val; int used; } neon_hmap_slot_t;
typedef struct { neon_hmap_slot_t *slots; size_t cap, count; } neon_hmap_t;
int    neon_hmap_init(neon_hmap_t *m, size_t cap);
int    neon_hmap_set(neon_hmap_t *m, uint64_t key, void *val);
void  *neon_hmap_get(const neon_hmap_t *m, uint64_t key);
void   neon_hmap_free(neon_hmap_t *m);

/* Ring buffer */
typedef struct {
    uint8_t *buf; size_t cap, head, tail, count;
} neon_ring_t;
int    neon_ring_init(neon_ring_t *r, size_t cap);
int    neon_ring_push(neon_ring_t *r, uint8_t b);
int    neon_ring_pop(neon_ring_t *r, uint8_t *b);
size_t neon_ring_avail(const neon_ring_t *r);

/* Yordamchi makrolar */
#define NEON_ARRAY_LEN(a)   (sizeof(a)/sizeof((a)[0]))
#define NEON_ALIGN_UP(x, a) (((x) + (a) - 1) & ~((a) - 1))
#define NEON_MIN(a,b)       ((a)<(b)?(a):(b))
#define NEON_MAX(a,b)       ((a)>(b)?(a):(b))
#define NEON_UNUSED(x)      ((void)(x))
#define NEON_BIT(n)         (1ULL << (n))

#endif /* NEON_STD_H */
