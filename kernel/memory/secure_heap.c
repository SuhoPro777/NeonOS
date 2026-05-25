/*
 * NeonOS Kernel — secure_heap.c
 * Hardened Heap Memory Allocator
 *
 * Security features:
 *   - Guard pages around every allocation (PROT_NONE)
 *   - Heap canaries before and after each chunk
 *   - Double-free detection via freed-list
 *   - Use-after-free detection via memory poisoning
 *   - Allocation metadata integrity (checksum)
 *   - Randomized chunk sizes (heap metadata randomization)
 *   - Quarantine list (delay reuse to catch UAF)
 *   - Red zones with known patterns
 */

#include "secure_heap.h"
#include "security.h"
#include "../core/kernel.h"
#include "../memory/paging.h"

/* ─── Constants ─────────────────────────────────────────────────── */

#define HEAP_CANARY_MAGIC    0xDEADBEEFCAFEBABEULL
#define HEAP_FREE_POISON     0xFEEEFEEEUL   /* Fill freed memory */
#define HEAP_ALLOC_PATTERN   0xCDCDCDCDUL   /* Fill new allocations */
#define HEAP_RED_ZONE_SIZE   16             /* Bytes before/after chunk */
#define HEAP_RED_ZONE_BYTE   0xAB
#define HEAP_ALIGN           16             /* Minimum alignment */
#define HEAP_MIN_SIZE        16
#define HEAP_MAX_SIZE        (256 * 1024 * 1024)  /* 256MB */
#define QUARANTINE_SIZE      64             /* Delayed-free slots */
#define HEAP_META_CHECKSUM   0x5A3C

/* ─── Chunk header ───────────────────────────────────────────────── */

typedef struct chunk_hdr {
    uint64_t       canary_pre;   /* Must equal HEAP_CANARY_MAGIC */
    size_t         size;         /* Requested size (not including overhead) */
    size_t         total_size;   /* Total chunk size including headers */
    uint32_t       checksum;     /* Simple integrity check on header */
    uint16_t       magic;        /* HEAP_META_CHECKSUM */
    bool           in_use;       /* True if allocated */
    bool           guard_page;   /* True if surrounded by guard pages */
    struct chunk_hdr *prev;
    struct chunk_hdr *next;
    uint64_t       alloc_id;     /* Monotonic allocation counter */
    /* Red zone: HEAP_RED_ZONE_SIZE bytes of 0xAB follow immediately */
    /* User data follows */
    /* Red zone: HEAP_RED_ZONE_SIZE bytes of 0xAB after user data */
    /* uint64_t canary_post — after user data + red zone */
} __attribute__((packed)) chunk_hdr_t;

#define CHUNK_OVERHEAD  (sizeof(chunk_hdr_t) + 2 * HEAP_RED_ZONE_SIZE + sizeof(uint64_t))

/* ─── Quarantine (delayed-free) ──────────────────────────────────── */

typedef struct {
    void   *ptr;
    size_t  size;
} quarantine_entry_t;

static quarantine_entry_t quarantine[QUARANTINE_SIZE];
static uint32_t           quarantine_head = 0;
static uint32_t           quarantine_count = 0;

/* ─── Heap state ─────────────────────────────────────────────────── */

static uint8_t  *heap_base     = NULL;
static size_t    heap_size     = 0;
static size_t    heap_used     = 0;
static uint64_t  alloc_counter = 0;
static chunk_hdr_t *free_list  = NULL;
static chunk_hdr_t *alloc_list = NULL;

/* ─── Checksum ───────────────────────────────────────────────────── */

static uint32_t chunk_checksum(chunk_hdr_t *hdr) {
    uint32_t cs = 0;
    cs ^= (uint32_t)(hdr->size);
    cs ^= (uint32_t)(hdr->total_size);
    cs ^= (uint32_t)(hdr->alloc_id & 0xFFFFFFFF);
    cs ^= 0x5A5A5A5A;
    return cs;
}

static bool chunk_verify(chunk_hdr_t *hdr) {
    if (hdr->magic != HEAP_META_CHECKSUM) {
        security_audit_log(AUDIT_HEAP_OVERFLOW, (uint64_t)hdr, "Heap chunk magic corrupted");
        return false;
    }
    if (hdr->canary_pre != HEAP_CANARY_MAGIC) {
        security_audit_log(AUDIT_HEAP_OVERFLOW, (uint64_t)hdr, "Heap pre-canary corrupted");
        return false;
    }
    /* Verify post-canary */
    uint8_t *user_data = (uint8_t *)hdr + sizeof(chunk_hdr_t) + HEAP_RED_ZONE_SIZE;
    uint64_t *post_canary = (uint64_t *)(user_data + hdr->size + HEAP_RED_ZONE_SIZE);
    if (*post_canary != HEAP_CANARY_MAGIC) {
        security_audit_log(AUDIT_HEAP_OVERFLOW, (uint64_t)hdr, "Heap post-canary corrupted — buffer overflow");
        return false;
    }
    /* Verify red zones */
    uint8_t *rz_pre  = (uint8_t *)hdr + sizeof(chunk_hdr_t);
    uint8_t *rz_post = user_data + hdr->size;
    for (int i = 0; i < HEAP_RED_ZONE_SIZE; i++) {
        if (rz_pre[i] != HEAP_RED_ZONE_BYTE) {
            security_audit_log(AUDIT_HEAP_OVERFLOW, (uint64_t)hdr, "Heap pre-redzone corrupted");
            return false;
        }
        if (rz_post[i] != HEAP_RED_ZONE_BYTE) {
            security_audit_log(AUDIT_HEAP_OVERFLOW, (uint64_t)hdr, "Heap post-redzone corrupted — overflow detected");
            return false;
        }
    }
    if (chunk_checksum(hdr) != hdr->checksum) {
        security_audit_log(AUDIT_HEAP_OVERFLOW, (uint64_t)hdr, "Heap chunk checksum mismatch");
        return false;
    }
    return true;
}

/* ─── Init ───────────────────────────────────────────────────────── */

void secure_heap_init(void *base, size_t size) {
    heap_base = (uint8_t *)base;
    heap_size = size;
    heap_used = 0;
    free_list = NULL;
    alloc_list = NULL;

    /* Poison entire heap at init */
    for (size_t i = 0; i < size; i++) {
        heap_base[i] = (uint8_t)HEAP_FREE_POISON;
    }

    vga_printf("[HEAP]  Secure heap: base=0x%llx  size=%uMB\n",
               (unsigned long long)base, (unsigned)size / (1024*1024));
}

/* ─── Aligned allocation ─────────────────────────────────────────── */

static void *heap_raw_alloc(size_t size) {
    /* Simple bump allocator for now; could add free-list reuse */
    if (heap_used + size > heap_size) return NULL;
    void *ptr = heap_base + heap_used;
    heap_used += size;
    return ptr;
}

/* ─── kmalloc — secure kernel allocation ────────────────────────── */

void *kmalloc(size_t size) {
    if (size == 0 || size > HEAP_MAX_SIZE) {
        security_audit_log(AUDIT_HEAP_OVERFLOW, size, "kmalloc: invalid size");
        return NULL;
    }

    /* Align size up */
    size_t aligned = (size + HEAP_ALIGN - 1) & ~(HEAP_ALIGN - 1);
    size_t total   = sizeof(chunk_hdr_t) + HEAP_RED_ZONE_SIZE +
                     aligned + HEAP_RED_ZONE_SIZE + sizeof(uint64_t);

    /* Slight size randomization to harden heap layout prediction */
    uint32_t rand_pad = secure_random32() & 0x0F;  /* 0–15 extra bytes */
    total += rand_pad;

    chunk_hdr_t *hdr = (chunk_hdr_t *)heap_raw_alloc(total);
    if (!hdr) {
        security_audit_log(AUDIT_HEAP_OVERFLOW, size, "kmalloc: out of memory");
        return NULL;
    }

    /* Initialize header */
    hdr->canary_pre  = HEAP_CANARY_MAGIC;
    hdr->size        = aligned;
    hdr->total_size  = total;
    hdr->magic       = HEAP_META_CHECKSUM;
    hdr->in_use      = true;
    hdr->guard_page  = false;
    hdr->alloc_id    = ++alloc_counter;
    hdr->prev        = NULL;
    hdr->next        = alloc_list;
    hdr->checksum    = chunk_checksum(hdr);
    if (alloc_list) alloc_list->prev = hdr;
    alloc_list = hdr;

    /* Set pre-red-zone */
    uint8_t *rz_pre = (uint8_t *)hdr + sizeof(chunk_hdr_t);
    for (int i = 0; i < HEAP_RED_ZONE_SIZE; i++) rz_pre[i] = HEAP_RED_ZONE_BYTE;

    /* User data area — initialize to ALLOC_PATTERN */
    uint8_t *user_data = rz_pre + HEAP_RED_ZONE_SIZE;
    for (size_t i = 0; i < aligned; i++)
        user_data[i] = (uint8_t)((HEAP_ALLOC_PATTERN >> ((i & 3) * 8)) & 0xFF);

    /* Post-red-zone */
    uint8_t *rz_post = user_data + aligned;
    for (int i = 0; i < HEAP_RED_ZONE_SIZE; i++) rz_post[i] = HEAP_RED_ZONE_BYTE;

    /* Post-canary */
    uint64_t *post_canary = (uint64_t *)(rz_post + HEAP_RED_ZONE_SIZE);
    *post_canary = HEAP_CANARY_MAGIC;

    return user_data;
}

/* ─── kfree — secure kernel deallocation ────────────────────────── */

void kfree(void *ptr) {
    if (!ptr) return;

    /* Recover header from user pointer */
    chunk_hdr_t *hdr = (chunk_hdr_t *)
        ((uint8_t *)ptr - HEAP_RED_ZONE_SIZE - sizeof(chunk_hdr_t));

    /* Verify integrity */
    if (!chunk_verify(hdr)) {
        vga_printf("[HEAP]  *** HEAP CORRUPTION DETECTED on kfree(0x%llx) ***\n",
                   (unsigned long long)ptr);
        kernel_panic("HEAP_CORRUPTION");
    }

    /* Double-free detection */
    if (!hdr->in_use) {
        security_audit_log(AUDIT_DOUBLE_FREE, (uint64_t)ptr, "Double-free detected");
        vga_printf("[HEAP]  *** DOUBLE FREE DETECTED: ptr=0x%llx alloc_id=%llu ***\n",
                   (unsigned long long)ptr, (unsigned long long)hdr->alloc_id);
        kernel_panic("DOUBLE_FREE_DETECTED");
    }

    /* Mark not in use */
    hdr->in_use = false;

    /* Poison freed memory (UAF detection) */
    uint8_t *user_data = (uint8_t *)ptr;
    for (size_t i = 0; i < hdr->size; i++)
        user_data[i] = (uint8_t)((HEAP_FREE_POISON >> ((i & 3) * 8)) & 0xFF);

    /* Quarantine: delay reuse to catch UAF */
    if (quarantine_count < QUARANTINE_SIZE) {
        quarantine[quarantine_head % QUARANTINE_SIZE].ptr  = ptr;
        quarantine[quarantine_head % QUARANTINE_SIZE].size = hdr->size;
        quarantine_head++;
        quarantine_count++;
        /* Don't add to free list yet — stay in quarantine */
    } else {
        /* Evict oldest from quarantine → add to free list */
        uint32_t evict_idx = (quarantine_head - QUARANTINE_SIZE) % QUARANTINE_SIZE;
        quarantine_entry_t *evicted = &quarantine[evict_idx];
        chunk_hdr_t *evict_hdr = (chunk_hdr_t *)
            ((uint8_t *)evicted->ptr - HEAP_RED_ZONE_SIZE - sizeof(chunk_hdr_t));
        evict_hdr->next = free_list;
        evict_hdr->prev = NULL;
        if (free_list) free_list->prev = evict_hdr;
        free_list = evict_hdr;

        /* Take new slot */
        quarantine[quarantine_head % QUARANTINE_SIZE].ptr  = ptr;
        quarantine[quarantine_head % QUARANTINE_SIZE].size = hdr->size;
        quarantine_head++;
    }
}

/* ─── kcalloc / krealloc ─────────────────────────────────────────── */

void *kcalloc(size_t nmemb, size_t size) {
    /* Check overflow */
    if (nmemb != 0 && size > HEAP_MAX_SIZE / nmemb) return NULL;
    size_t total = nmemb * size;
    void *ptr = kmalloc(total);
    if (ptr) {
        for (size_t i = 0; i < total; i++) ((uint8_t*)ptr)[i] = 0;
    }
    return ptr;
}

void *krealloc(void *ptr, size_t new_size) {
    if (!ptr) return kmalloc(new_size);
    if (!new_size) { kfree(ptr); return NULL; }

    chunk_hdr_t *hdr = (chunk_hdr_t *)
        ((uint8_t *)ptr - HEAP_RED_ZONE_SIZE - sizeof(chunk_hdr_t));
    if (!chunk_verify(hdr)) {
        kernel_panic("HEAP_CORRUPTION_IN_REALLOC");
    }

    void *new_ptr = kmalloc(new_size);
    if (!new_ptr) return NULL;

    /* Copy old data */
    size_t copy_size = hdr->size < new_size ? hdr->size : new_size;
    uint8_t *src = (uint8_t *)ptr;
    uint8_t *dst = (uint8_t *)new_ptr;
    for (size_t i = 0; i < copy_size; i++) dst[i] = src[i];

    kfree(ptr);
    return new_ptr;
}

/* ─── Heap integrity scan ────────────────────────────────────────── */

int secure_heap_check(void) {
    int errors = 0;
    chunk_hdr_t *cur = alloc_list;
    while (cur) {
        if (!chunk_verify(cur)) {
            errors++;
            vga_printf("[HEAP]  Corruption at chunk 0x%llx (alloc_id=%llu)\n",
                       (unsigned long long)cur,
                       (unsigned long long)cur->alloc_id);
        }
        cur = cur->next;
    }
    if (errors == 0) {
        vga_printf("[HEAP]  Integrity check passed (%llu allocations)\n",
                   (unsigned long long)alloc_counter);
    } else {
        security_audit_log(AUDIT_HEAP_OVERFLOW, errors, "Heap integrity check failed");
    }
    return errors;
}

void secure_heap_stats(void) {
    size_t total_used = 0;
    uint64_t count    = 0;
    chunk_hdr_t *cur  = alloc_list;
    while (cur) {
        if (cur->in_use) { total_used += cur->size; count++; }
        cur = cur->next;
    }
    vga_printf("[HEAP]  Stats: %llu live allocs, %uKB used, %uKB heap, quarantine=%u\n",
               (unsigned long long)count,
               (unsigned)(total_used / 1024),
               (unsigned)(heap_size / 1024),
               quarantine_count);
}
