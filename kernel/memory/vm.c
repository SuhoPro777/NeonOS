/*
 * NeonOS Virtual Memory Manager
 * ================================
 * mmap, munmap, mprotect, copy-on-write, demand paging.
 */

#include "vm.h"
#include "paging.h"
#include "allocator.h"
#include "../core/kernel.h"
#include "../process/process.h"

#define VMA_READ    0x01
#define VMA_WRITE   0x02
#define VMA_EXEC    0x04
#define VMA_SHARED  0x08
#define VMA_ANON    0x10
#define VMA_STACK   0x20
#define VMA_FILE    0x40

typedef struct vma {
    uint64_t     start;
    uint64_t     end;
    uint32_t     flags;
    uint32_t     pg_flags;   /* Page table flags */
    struct file *file;       /* NULL for anonymous */
    uint64_t     offset;
    struct vma  *next;
    struct vma  *prev;
} vma_t;

typedef struct {
    vma_t    *vmas;          /* Sorted linked list */
    uint64_t  brk;           /* Heap break point */
    uint64_t  stack_top;
    uint64_t  mmap_base;     /* mmap region start */
    uint64_t  total_mapped;
    uint64_t  page_dir;      /* Physical address of PML4 */
} mm_t;

/*
 * vma_find - Find VMA containing address
 */
static vma_t *vma_find(mm_t *mm, uint64_t addr) {
    for (vma_t *vma = mm->vmas; vma; vma = vma->next) {
        if (addr >= vma->start && addr < vma->end) return vma;
    }
    return NULL;
}

/*
 * vma_insert - Insert a new VMA (sorted by start address)
 */
static int vma_insert(mm_t *mm, vma_t *new_vma) {
    vma_t *prev = NULL;
    vma_t *cur  = mm->vmas;

    while (cur && cur->start < new_vma->start) {
        prev = cur;
        cur  = cur->next;
    }

    new_vma->prev = prev;
    new_vma->next = cur;
    if (prev) prev->next = new_vma;
    else       mm->vmas  = new_vma;
    if (cur)  cur->prev  = new_vma;

    mm->total_mapped += new_vma->end - new_vma->start;
    return 0;
}

/*
 * do_mmap - Map memory into process address space
 */
void *do_mmap(mm_t *mm, void *hint, size_t len, int prot, int flags,
              struct file *file, uint64_t offset) {
    if (!len) return (void *)-EINVAL;

    /* Align length to page boundary */
    len = (len + 4095) & ~4095ULL;

    /* Choose address */
    uint64_t addr;
    if (hint && !(flags & MAP_FIXED)) {
        addr = (uint64_t)hint;
    } else {
        /* Auto-select from mmap region */
        addr = mm->mmap_base;
        mm->mmap_base += len + 4096;  /* Gap between mappings */
    }

    /* Align to page boundary */
    addr &= ~4095ULL;

    /* Check for conflicts */
    for (vma_t *vma = mm->vmas; vma; vma = vma->next) {
        if (addr + len > vma->start && addr < vma->end) {
            if (flags & MAP_FIXED) {
                /* Unmap conflicting region */
                do_munmap(mm, (void *)addr, len);
            } else {
                addr = vma->end;
                addr = (addr + 4095) & ~4095ULL;
            }
        }
    }

    /* Create VMA */
    vma_t *vma = kmalloc(sizeof(vma_t));
    if (!vma) return (void *)-ENOMEM;

    vma->start    = addr;
    vma->end      = addr + len;
    vma->flags    = 0;
    vma->file     = file;
    vma->offset   = offset;
    vma->next     = NULL;
    vma->prev     = NULL;

    if (prot & PROT_READ)  vma->flags |= VMA_READ;
    if (prot & PROT_WRITE) vma->flags |= VMA_WRITE;
    if (prot & PROT_EXEC)  vma->flags |= VMA_EXEC;
    if (flags & MAP_SHARED) vma->flags |= VMA_SHARED;
    if (!file)              vma->flags |= VMA_ANON;
    if (file)               vma->flags |= VMA_FILE;

    /* Page table flags */
    vma->pg_flags = PAGE_PRESENT;
    if (prot & PROT_WRITE) vma->pg_flags |= PAGE_WRITE;
    if (!(prot & PROT_EXEC)) vma->pg_flags |= PAGE_NX;
    if (!(flags & MAP_FIXED)) vma->pg_flags |= PAGE_USER;

    vma_insert(mm, vma);

    /* For MAP_POPULATE: map pages immediately */
    if (flags & MAP_POPULATE) {
        for (uint64_t va = addr; va < addr + len; va += 4096) {
            uint64_t phys = pmm_alloc_page();
            if (!phys) {
                do_munmap(mm, (void *)addr, len);
                return (void *)-ENOMEM;
            }
            paging_map(va, phys, vma->pg_flags);
            if (vma->flags & VMA_ANON) {
                memset((void *)va, 0, 4096);
            } else if (file) {
                /* Read from file */
                vfs_read_page(file, offset + (va - addr), (void *)va);
            }
        }
    }

    return (void *)addr;
}

/*
 * do_munmap - Unmap memory region
 */
int do_munmap(mm_t *mm, void *addr_ptr, size_t len) {
    uint64_t addr = (uint64_t)addr_ptr;
    len = (len + 4095) & ~4095ULL;

    vma_t *vma = mm->vmas;
    while (vma) {
        vma_t *next = vma->next;

        if (vma->start >= addr + len || vma->end <= addr) {
            vma = next; continue;
        }

        /* Unmap overlapping pages */
        uint64_t unmap_start = (vma->start < addr)       ? addr       : vma->start;
        uint64_t unmap_end   = (vma->end   > addr + len) ? addr + len : vma->end;

        for (uint64_t va = unmap_start; va < unmap_end; va += 4096) {
            paging_unmap(va);
            /* Free physical page if anonymous */
            if (vma->flags & VMA_ANON) {
                uint64_t phys = paging_get_phys(va);
                if (phys) pmm_free_page(phys);
            }
        }

        /* Handle partial unmap */
        if (unmap_start > vma->start) {
            /* Split: keep left part */
            vma_t *left = kmalloc(sizeof(vma_t));
            *left = *vma;
            left->end  = unmap_start;
            left->next = vma;
            vma->prev  = left;
            if (left->prev) left->prev->next = left;
            else mm->vmas = left;
        }

        if (unmap_end < vma->end) {
            /* Split: keep right part */
            vma->start = unmap_end;
            vma = next; continue;
        }

        /* Remove entire VMA */
        if (vma->prev) vma->prev->next = vma->next;
        else mm->vmas = vma->next;
        if (vma->next) vma->next->prev = vma->prev;

        mm->total_mapped -= vma->end - vma->start;
        kfree(vma);
        vma = next;
    }
    return 0;
}

/*
 * handle_page_fault - Demand paging handler
 */
int handle_page_fault(mm_t *mm, uint64_t fault_addr,
                       bool write, bool user) {
    vma_t *vma = vma_find(mm, fault_addr);
    if (!vma) return -EFAULT;   /* Segfault */

    /* Permission check */
    if (write && !(vma->flags & VMA_WRITE)) {
        /* Copy-on-Write? */
        if (vma->flags & VMA_SHARED) return -EACCES;

        /* COW: duplicate page */
        uint64_t phys_old = paging_get_phys(fault_addr & ~4095ULL);
        uint64_t phys_new = pmm_alloc_page();
        if (!phys_new) return -ENOMEM;

        memcpy((void *)phys_new, (void *)phys_old, 4096);
        paging_map(fault_addr & ~4095ULL, phys_new,
                   vma->pg_flags | PAGE_WRITE);
        return 0;
    }

    if (user && !(vma->pg_flags & PAGE_USER)) return -EACCES;

    /* Demand page: allocate and map */
    uint64_t phys = pmm_alloc_page();
    if (!phys) return -ENOMEM;

    uint64_t page_start = fault_addr & ~4095ULL;

    if (vma->flags & VMA_ANON) {
        memset((void *)phys, 0, 4096);
    } else if (vma->flags & VMA_FILE && vma->file) {
        uint64_t file_offset = vma->offset + (page_start - vma->start);
        vfs_read_page(vma->file, file_offset, (void *)phys);
    }

    paging_map(page_start, phys, vma->pg_flags);
    return 0;
}

/*
 * do_brk - Set heap break point
 */
uint64_t do_brk(mm_t *mm, uint64_t new_brk) {
    if (new_brk == 0) return mm->brk;

    new_brk = (new_brk + 4095) & ~4095ULL;

    if (new_brk > mm->brk) {
        /* Expand heap */
        do_mmap(mm, (void *)mm->brk, new_brk - mm->brk,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                NULL, 0);
    } else if (new_brk < mm->brk) {
        /* Shrink heap */
        do_munmap(mm, (void *)new_brk, mm->brk - new_brk);
    }

    mm->brk = new_brk;
    return mm->brk;
}
