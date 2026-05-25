/*
 * NeonOS — Neon Standart Kutubxona implementatsiyasi
 */
#include "neon_std.h"
#include <string.h>

/* ── neon_vec ────────────────────────────────────────────────────────────── */
extern void *kmalloc(size_t);
extern void  kfree(void *);

int neon_vec_init(neon_vec_t *v, size_t elem_size, size_t initial_cap)
{
    v->elem_size = elem_size;
    v->len = 0; v->cap = initial_cap;
    v->data = kmalloc(elem_size * initial_cap);
    return v->data ? 0 : -1;
}
int neon_vec_push(neon_vec_t *v, const void *elem)
{
    if (v->len == v->cap) {
        size_t new_cap = v->cap * 2;
        void *nd = kmalloc(v->elem_size * new_cap);
        if (!nd) return -1;
        memcpy(nd, v->data, v->elem_size * v->len);
        kfree(v->data); v->data = nd; v->cap = new_cap;
    }
    memcpy((uint8_t*)v->data + v->len * v->elem_size, elem, v->elem_size);
    v->len++;
    return 0;
}
void *neon_vec_get(const neon_vec_t *v, size_t idx)
{
    if (idx >= v->len) return NULL;
    return (uint8_t*)v->data + idx * v->elem_size;
}
void neon_vec_free(neon_vec_t *v) { kfree(v->data); v->data=NULL; v->len=v->cap=0; }

/* ── neon_hmap ───────────────────────────────────────────────────────────── */
int neon_hmap_init(neon_hmap_t *m, size_t cap)
{
    m->slots = kmalloc(sizeof(neon_hmap_slot_t) * cap);
    if (!m->slots) return -1;
    memset(m->slots, 0, sizeof(neon_hmap_slot_t) * cap);
    m->cap = cap; m->count = 0;
    return 0;
}
int neon_hmap_set(neon_hmap_t *m, uint64_t key, void *val)
{
    if (m->count * 2 >= m->cap) return -1; /* yuklanish koeffitsienti 0.5 */
    size_t idx = (size_t)(key * 2654435761ULL >> 32) % m->cap;
    while (m->slots[idx].used && m->slots[idx].key != key)
        idx = (idx + 1) % m->cap;
    m->slots[idx].key = key; m->slots[idx].val = val; m->slots[idx].used = 1;
    m->count++;
    return 0;
}
void *neon_hmap_get(const neon_hmap_t *m, uint64_t key)
{
    size_t idx = (size_t)(key * 2654435761ULL >> 32) % m->cap;
    while (m->slots[idx].used) {
        if (m->slots[idx].key == key) return m->slots[idx].val;
        idx = (idx + 1) % m->cap;
    }
    return NULL;
}
void neon_hmap_free(neon_hmap_t *m) { kfree(m->slots); m->slots=NULL; m->cap=m->count=0; }

/* ── neon_ring ───────────────────────────────────────────────────────────── */
int neon_ring_init(neon_ring_t *r, size_t cap)
{
    r->buf = kmalloc(cap);
    if (!r->buf) return -1;
    r->cap = cap; r->head = r->tail = r->count = 0;
    return 0;
}
int neon_ring_push(neon_ring_t *r, uint8_t b)
{
    if (r->count == r->cap) return -1;
    r->buf[r->tail] = b;
    r->tail = (r->tail + 1) % r->cap;
    r->count++;
    return 0;
}
int neon_ring_pop(neon_ring_t *r, uint8_t *b)
{
    if (!r->count) return -1;
    *b = r->buf[r->head];
    r->head = (r->head + 1) % r->cap;
    r->count--;
    return 0;
}
size_t neon_ring_avail(const neon_ring_t *r) { return r->cap - r->count; }
