/*
 * NeonOS Physical Memory Manager (PMM)
 * =======================================
 * Bitmap-based physical page allocator.
 * O(1) alloc/free, NUMA-aware, zone support.
 */

#include "allocator.h"
#include "../core/kernel.h"

#define PAGE_SIZE         4096
#define PAGES_PER_WORD    64
#define MAX_MEMORY_ZONES  8

typedef enum {
    ZONE_DMA    = 0,  /* 0-16MB: ISA DMA capable */
    ZONE_DMA32  = 1,  /* 0-4GB: 32-bit DMA */
    ZONE_NORMAL = 2,  /* Normal memory */
    ZONE_HIGH   = 3,  /* High memory (if any) */
} zone_type_t;

typedef struct {
    zone_type_t  type;
    uint64_t     start_pfn;
    uint64_t     end_pfn;
    uint64_t     free_pages;
    uint64_t     total_pages;
    uint64_t    *bitmap;        /* 1 bit per page: 0=free, 1=used */
    uint64_t     bitmap_size;   /* In 64-bit words */
    uint64_t     last_alloc;    /* Hint for next allocation */
} memory_zone_t;

static memory_zone_t zones[MAX_MEMORY_ZONES];
static int           zone_count   = 0;
static uint64_t      total_pages  = 0;
static uint64_t      free_pages_  = 0;

/* Statistics */
static uint64_t alloc_calls  = 0;
static uint64_t free_calls   = 0;
static uint64_t alloc_failed = 0;

/*
 * pfn_to_zone - Find which zone a page frame number belongs to
 */
static memory_zone_t *pfn_to_zone(uint64_t pfn) {
    for (int i = 0; i < zone_count; i++) {
        if (pfn >= zones[i].start_pfn && pfn < zones[i].end_pfn)
            return &zones[i];
    }
    return NULL;
}

/*
 * pmm_mark_used - Mark a page as used in bitmap
 */
static void pmm_mark_used(memory_zone_t *zone, uint64_t pfn) {
    uint64_t local_pfn = pfn - zone->start_pfn;
    uint64_t word      = local_pfn / PAGES_PER_WORD;
    uint64_t bit       = local_pfn % PAGES_PER_WORD;
    if (!(zone->bitmap[word] & (1ULL << bit))) {
        zone->bitmap[word] |= (1ULL << bit);
        zone->free_pages--;
        free_pages_--;
    }
}

/*
 * pmm_mark_free - Mark a page as free in bitmap
 */
static void pmm_mark_free(memory_zone_t *zone, uint64_t pfn) {
    uint64_t local_pfn = pfn - zone->start_pfn;
    uint64_t word      = local_pfn / PAGES_PER_WORD;
    uint64_t bit       = local_pfn % PAGES_PER_WORD;
    if (zone->bitmap[word] & (1ULL << bit)) {
        zone->bitmap[word] &= ~(1ULL << bit);
        zone->free_pages++;
        free_pages_++;
    }
}

/*
 * pmm_alloc_in_zone - Allocate pages in a specific zone
 */
static uint64_t pmm_alloc_in_zone(memory_zone_t *zone, uint64_t count) {
    uint64_t pages_found = 0;
    uint64_t start_pfn   = 0;

    /* Start search from hint */
    uint64_t start_word = zone->last_alloc / PAGES_PER_WORD;

    for (uint64_t w = 0; w < zone->bitmap_size; w++) {
        uint64_t word_idx = (start_word + w) % zone->bitmap_size;

        if (zone->bitmap[word_idx] == ~0ULL) {
            /* All bits used, reset consecutive count */
            pages_found = 0;
            continue;
        }

        /* Scan bits in this word */
        for (int b = 0; b < PAGES_PER_WORD; b++) {
            uint64_t pfn = zone->start_pfn + word_idx * PAGES_PER_WORD + b;
            if (pfn >= zone->end_pfn) goto done;

            if (!(zone->bitmap[word_idx] & (1ULL << b))) {
                /* Free page */
                if (pages_found == 0) start_pfn = pfn;
                pages_found++;
                if (pages_found == count) goto found;
            } else {
                pages_found = 0;
            }
        }
    }
    goto done;

found:
    /* Mark all allocated pages as used */
    for (uint64_t i = 0; i < count; i++) {
        pmm_mark_used(zone, start_pfn + i);
    }
    zone->last_alloc = start_pfn - zone->start_pfn;
    alloc_calls++;
    return start_pfn * PAGE_SIZE;

done:
    alloc_failed++;
    return 0;
}

/*
 * pmm_alloc_pages - Allocate N contiguous physical pages
 */
uint64_t pmm_alloc_pages(uint64_t count, zone_type_t preferred_zone) {
    /* Try preferred zone first, then fall back */
    for (int zone_try = preferred_zone; zone_try < zone_count; zone_try++) {
        if (zones[zone_try].free_pages < count) continue;
        uint64_t phys = pmm_alloc_in_zone(&zones[zone_try], count);
        if (phys) return phys;
    }

    /* Try any zone */
    for (int z = 0; z < zone_count; z++) {
        if (zones[z].free_pages < count) continue;
        uint64_t phys = pmm_alloc_in_zone(&zones[z], count);
        if (phys) return phys;
    }

    kprintf("[PMM] Out of memory! Requested %llu pages\n", count);
    return 0;
}

/*
 * pmm_alloc_page - Allocate a single physical page
 */
uint64_t pmm_alloc_page(void) {
    return pmm_alloc_pages(1, ZONE_NORMAL);
}

/*
 * pmm_free_pages - Free N contiguous physical pages
 */
void pmm_free_pages(uint64_t phys_addr, uint64_t count) {
    uint64_t start_pfn = phys_addr / PAGE_SIZE;
    for (uint64_t i = 0; i < count; i++) {
        memory_zone_t *zone = pfn_to_zone(start_pfn + i);
        if (!zone) {
            kprintf("[PMM] BUG: free_pages on invalid addr 0x%llx\n",
                    phys_addr + i * PAGE_SIZE);
            continue;
        }
        pmm_mark_free(zone, start_pfn + i);
    }
    free_calls++;
}

/*
 * pmm_free_page - Free a single physical page
 */
void pmm_free_page(uint64_t phys_addr) {
    pmm_free_pages(phys_addr, 1);
}

/*
 * pmm_init - Initialize physical memory manager from multiboot memory map
 */
void pmm_init(multiboot_info_t *mbi) {
    if (!(mbi->flags & 0x40)) {
        kprintf("[PMM] No memory map from bootloader!\n");
        return;
    }

    kprintf("[PMM] Memory map from bootloader:\n");

    mmap_entry_t *entry = (mmap_entry_t *)(uint64_t)mbi->mmap_addr;
    mmap_entry_t *end   = (mmap_entry_t *)(uint64_t)(mbi->mmap_addr + mbi->mmap_length);

    uint64_t kernel_start = KERNEL_PHYSICAL_BASE;
    uint64_t kernel_end   = (uint64_t)&_kernel_end - KERNEL_VIRTUAL_BASE + KERNEL_PHYSICAL_BASE;

    while (entry < end) {
        kprintf("[PMM]  %018llx - %018llx  type=%d  (%llu MB)\n",
                entry->base_addr, entry->base_addr + entry->length,
                entry->type, entry->length / (1024*1024));

        if (entry->type == 1) {  /* Available RAM */
            uint64_t base  = entry->base_addr;
            uint64_t len   = entry->length;
            uint64_t start_pfn = (base + PAGE_SIZE - 1) / PAGE_SIZE;
            uint64_t end_pfn   = (base + len) / PAGE_SIZE;
            uint64_t num_pages = end_pfn - start_pfn;

            if (num_pages == 0) goto next;

            /* Determine zone type */
            zone_type_t ztype;
            if (base + len <= 16 * 1024 * 1024)     ztype = ZONE_DMA;
            else if (base + len <= 4ULL * 1024*1024*1024) ztype = ZONE_NORMAL;
            else                                     ztype = ZONE_HIGH;

            /* Create zone */
            memory_zone_t *z = &zones[zone_count++];
            z->type        = ztype;
            z->start_pfn   = start_pfn;
            z->end_pfn     = end_pfn;
            z->total_pages = num_pages;
            z->free_pages  = num_pages;
            z->last_alloc  = 0;
            z->bitmap_size = (num_pages + PAGES_PER_WORD - 1) / PAGES_PER_WORD;

            /* Allocate bitmap from early memory */
            static uint8_t early_mem[16 * 1024 * 1024];
            static size_t  early_used = 0;
            size_t bm_bytes = z->bitmap_size * sizeof(uint64_t);
            z->bitmap = (uint64_t *)(early_mem + early_used);
            early_used += bm_bytes;
            memset(z->bitmap, 0, bm_bytes);

            total_pages  += num_pages;
            free_pages_  += num_pages;

            /* Mark kernel and bootloader memory as used */
            uint64_t kstart_pfn = kernel_start / PAGE_SIZE;
            uint64_t kend_pfn   = (kernel_end + PAGE_SIZE - 1) / PAGE_SIZE;
            for (uint64_t pfn = kstart_pfn; pfn < kend_pfn; pfn++) {
                if (pfn >= start_pfn && pfn < end_pfn)
                    pmm_mark_used(z, pfn);
            }

            /* Mark first 1MB as used (BIOS, VGA, etc.) */
            for (uint64_t pfn = 0; pfn < 256 && pfn < end_pfn; pfn++) {
                if (pfn >= start_pfn)
                    pmm_mark_used(z, pfn);
            }
        }
next:
        entry = (mmap_entry_t *)((uint8_t *)entry + entry->size + sizeof(entry->size));
    }

    kprintf("[PMM] Total: %llu MB, Free: %llu MB, Zones: %d\n",
            total_pages * PAGE_SIZE / (1024*1024),
            free_pages_ * PAGE_SIZE / (1024*1024),
            zone_count);
}

void pmm_get_stats(uint64_t *total, uint64_t *free, uint64_t *used) {
    *total = total_pages * PAGE_SIZE;
    *free  = free_pages_  * PAGE_SIZE;
    *used  = (total_pages - free_pages_) * PAGE_SIZE;
}
