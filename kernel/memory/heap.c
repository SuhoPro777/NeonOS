/*
 * NeonOS Kernel Heap Allocator
 * Implements a free-list based allocator with coalescing
 */

#include "heap.h"
#include "paging.h"
#include "../core/kernel.h"

#define HEAP_MAGIC     0xDEADBEEF
#define HEAP_MIN_SIZE  32
#define HEAP_ALIGN     16

/* Block header */
typedef struct block_header {
    uint32_t magic;
    size_t   size;
    bool     free;
    struct   block_header *next;
    struct   block_header *prev;
} __attribute__((aligned(HEAP_ALIGN))) block_header_t;

static void  *heap_start  = NULL;
static void  *heap_end    = NULL;
static size_t heap_size   = 0;
static size_t used_memory = 0;
static block_header_t *first_block = NULL;

/* Statistics */
static uint64_t alloc_count = 0;
static uint64_t free_count  = 0;

/*
 * heap_init - Initialize the kernel heap
 */
void heap_init(uint64_t start, size_t initial_size) {
    heap_start = (void *)start;
    heap_end   = (void *)(start + initial_size);
    heap_size  = initial_size;

    /* Map heap pages */
    for (uint64_t addr = start; addr < start + initial_size; addr += 4096) {
        uint64_t phys = pmm_alloc_page();
        paging_map(addr, phys, PAGE_PRESENT | PAGE_WRITE);
    }

    /* Initialize first free block */
    first_block = (block_header_t *)heap_start;
    first_block->magic = HEAP_MAGIC;
    first_block->size  = initial_size - sizeof(block_header_t);
    first_block->free  = true;
    first_block->next  = NULL;
    first_block->prev  = NULL;
}

/*
 * kmalloc - Allocate kernel memory
 */
void *kmalloc(size_t size) {
    if (size == 0) return NULL;

    /* Align size */
    size = ALIGN(size, HEAP_ALIGN);

    block_header_t *block = first_block;

    /* First-fit search */
    while (block) {
        if (block->magic != HEAP_MAGIC) {
            kernel_panic("Heap corruption detected!");
        }

        if (block->free && block->size >= size) {
            /* Split block if large enough */
            if (block->size >= size + sizeof(block_header_t) + HEAP_MIN_SIZE) {
                block_header_t *new_block = (block_header_t *)
                    ((uint8_t *)block + sizeof(block_header_t) + size);
                new_block->magic = HEAP_MAGIC;
                new_block->size  = block->size - size - sizeof(block_header_t);
                new_block->free  = true;
                new_block->next  = block->next;
                new_block->prev  = block;
                if (block->next) block->next->prev = new_block;
                block->next = new_block;
                block->size = size;
            }

            block->free = false;
            used_memory += block->size;
            alloc_count++;

            return (void *)((uint8_t *)block + sizeof(block_header_t));
        }

        block = block->next;
    }

    /* Expand heap if needed */
    if (heap_expand(size + sizeof(block_header_t))) {
        return kmalloc(size);
    }

    return NULL; /* Out of memory */
}

/*
 * kfree - Free kernel memory
 */
void kfree(void *ptr) {
    if (!ptr) return;

    block_header_t *block = (block_header_t *)
        ((uint8_t *)ptr - sizeof(block_header_t));

    if (block->magic != HEAP_MAGIC) {
        kernel_panic("kfree: invalid pointer or heap corruption!");
        return;
    }

    if (block->free) {
        kernel_panic("kfree: double free detected!");
        return;
    }

    block->free = true;
    used_memory -= block->size;
    free_count++;

    /* Coalesce with next block */
    if (block->next && block->next->free) {
        block->size += sizeof(block_header_t) + block->next->size;
        block->next = block->next->next;
        if (block->next) block->next->prev = block;
    }

    /* Coalesce with previous block */
    if (block->prev && block->prev->free) {
        block->prev->size += sizeof(block_header_t) + block->size;
        block->prev->next = block->next;
        if (block->next) block->next->prev = block->prev;
    }
}

/*
 * krealloc - Resize allocated memory
 */
void *krealloc(void *ptr, size_t new_size) {
    if (!ptr) return kmalloc(new_size);
    if (!new_size) { kfree(ptr); return NULL; }

    block_header_t *block = (block_header_t *)
        ((uint8_t *)ptr - sizeof(block_header_t));

    if (block->size >= new_size) return ptr;

    void *new_ptr = kmalloc(new_size);
    if (!new_ptr) return NULL;

    memcpy(new_ptr, ptr, block->size);
    kfree(ptr);
    return new_ptr;
}

/*
 * kcalloc - Allocate and zero memory
 */
void *kcalloc(size_t nmemb, size_t size) {
    void *ptr = kmalloc(nmemb * size);
    if (ptr) memset(ptr, 0, nmemb * size);
    return ptr;
}

void heap_get_stats(size_t *total, size_t *used, size_t *free_mem) {
    *total    = heap_size;
    *used     = used_memory;
    *free_mem = heap_size - used_memory;
}
