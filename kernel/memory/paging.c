/*
 * NeonOS - Virtual Memory / Paging
 * Implements 4-level paging for x86_64
 */

#include "paging.h"
#include "allocator.h"
#include "../core/kernel.h"

/* Page table entries */
#define PAGE_PRESENT    (1ULL << 0)
#define PAGE_WRITE      (1ULL << 1)
#define PAGE_USER       (1ULL << 2)
#define PAGE_PWT        (1ULL << 3)
#define PAGE_PCD        (1ULL << 4)
#define PAGE_ACCESSED   (1ULL << 5)
#define PAGE_DIRTY      (1ULL << 6)
#define PAGE_HUGE       (1ULL << 7)
#define PAGE_GLOBAL     (1ULL << 8)
#define PAGE_NX         (1ULL << 63)

#define PAGE_SIZE       4096
#define PAGE_SIZE_2M    (2 * 1024 * 1024)
#define PAGE_SIZE_1G    (1024 * 1024 * 1024)
#define ENTRIES_PER_TABLE 512

/* Extract page table indices from virtual address */
#define PML4_INDEX(va)  (((va) >> 39) & 0x1FF)
#define PDPT_INDEX(va)  (((va) >> 30) & 0x1FF)
#define PD_INDEX(va)    (((va) >> 21) & 0x1FF)
#define PT_INDEX(va)    (((va) >> 12) & 0x1FF)
#define PAGE_OFFSET(va) ((va) & 0xFFF)

/* Physical address from page entry */
#define PTE_ADDR(e)     ((e) & 0x000FFFFFFFFFF000ULL)

/* Kernel page table (PML4) */
static uint64_t *kernel_pml4 = NULL;

/* Page fault handler counter */
static uint64_t page_fault_count = 0;

/*
 * paging_init - Initialize virtual memory system
 */
void paging_init(void) {
    /* Allocate kernel PML4 (page-aligned) */
    kernel_pml4 = (uint64_t *)pmm_alloc_page();
    if (!kernel_pml4) {
        kernel_panic("Failed to allocate kernel PML4!");
    }

    /* Zero out PML4 */
    for (int i = 0; i < ENTRIES_PER_TABLE; i++) {
        kernel_pml4[i] = 0;
    }

    /* Identity map first 4MB for kernel boot */
    for (uint64_t addr = 0; addr < 4 * 1024 * 1024; addr += PAGE_SIZE) {
        paging_map(addr, addr, PAGE_PRESENT | PAGE_WRITE);
    }

    /* Map kernel to higher half */
    for (uint64_t addr = KERNEL_PHYSICAL_BASE;
         addr < KERNEL_PHYSICAL_BASE + 16 * 1024 * 1024;
         addr += PAGE_SIZE) {
        paging_map(KERNEL_VIRTUAL_BASE + addr - KERNEL_PHYSICAL_BASE,
                   addr, PAGE_PRESENT | PAGE_WRITE | PAGE_GLOBAL);
    }

    /* Load new page table */
    __asm__ volatile("mov %0, %%cr3" : : "r"((uint64_t)kernel_pml4));

    /* Enable NX bit in EFER */
    uint64_t efer;
    __asm__ volatile("rdmsr" : "=A"(efer) : "c"(0xC0000080));
    efer |= (1 << 11); /* NXE bit */
    __asm__ volatile("wrmsr" : : "A"(efer), "c"(0xC0000080));
}

/*
 * paging_map - Map virtual address to physical address
 */
int paging_map(uint64_t virt, uint64_t phys, uint64_t flags) {
    uint64_t *pml4 = kernel_pml4;

    /* PML4 entry */
    uint64_t *pdpt;
    if (!(pml4[PML4_INDEX(virt)] & PAGE_PRESENT)) {
        pdpt = (uint64_t *)pmm_alloc_page();
        if (!pdpt) return -1;
        for (int i = 0; i < ENTRIES_PER_TABLE; i++) pdpt[i] = 0;
        pml4[PML4_INDEX(virt)] = (uint64_t)pdpt | PAGE_PRESENT | PAGE_WRITE;
    } else {
        pdpt = (uint64_t *)PTE_ADDR(pml4[PML4_INDEX(virt)]);
    }

    /* PDPT entry */
    uint64_t *pd;
    if (!(pdpt[PDPT_INDEX(virt)] & PAGE_PRESENT)) {
        pd = (uint64_t *)pmm_alloc_page();
        if (!pd) return -1;
        for (int i = 0; i < ENTRIES_PER_TABLE; i++) pd[i] = 0;
        pdpt[PDPT_INDEX(virt)] = (uint64_t)pd | PAGE_PRESENT | PAGE_WRITE;
    } else {
        pd = (uint64_t *)PTE_ADDR(pdpt[PDPT_INDEX(virt)]);
    }

    /* PD entry */
    uint64_t *pt;
    if (!(pd[PD_INDEX(virt)] & PAGE_PRESENT)) {
        pt = (uint64_t *)pmm_alloc_page();
        if (!pt) return -1;
        for (int i = 0; i < ENTRIES_PER_TABLE; i++) pt[i] = 0;
        pd[PD_INDEX(virt)] = (uint64_t)pt | PAGE_PRESENT | PAGE_WRITE;
    } else {
        pt = (uint64_t *)PTE_ADDR(pd[PD_INDEX(virt)]);
    }

    /* PT entry (final mapping) */
    pt[PT_INDEX(virt)] = (phys & ~0xFFFULL) | flags;

    /* Flush TLB for this address */
    __asm__ volatile("invlpg (%0)" : : "r"(virt) : "memory");

    return 0;
}

/*
 * paging_unmap - Unmap a virtual address
 */
void paging_unmap(uint64_t virt) {
    uint64_t *pml4 = kernel_pml4;

    if (!(pml4[PML4_INDEX(virt)] & PAGE_PRESENT)) return;
    uint64_t *pdpt = (uint64_t *)PTE_ADDR(pml4[PML4_INDEX(virt)]);

    if (!(pdpt[PDPT_INDEX(virt)] & PAGE_PRESENT)) return;
    uint64_t *pd = (uint64_t *)PTE_ADDR(pdpt[PDPT_INDEX(virt)]);

    if (!(pd[PD_INDEX(virt)] & PAGE_PRESENT)) return;
    uint64_t *pt = (uint64_t *)PTE_ADDR(pd[PD_INDEX(virt)]);

    pt[PT_INDEX(virt)] = 0;
    __asm__ volatile("invlpg (%0)" : : "r"(virt) : "memory");
}

/*
 * page_fault_handler - Handle page faults
 */
void page_fault_handler(uint64_t error_code, uint64_t fault_addr) {
    page_fault_count++;

    bool present    = error_code & 0x01;
    bool write      = error_code & 0x02;
    bool user       = error_code & 0x04;
    bool reserved   = error_code & 0x08;
    bool instr_fetch = error_code & 0x10;

    /* Try to handle demand paging */
    if (!present && !reserved) {
        /* Allocate new page */
        uint64_t new_page = pmm_alloc_page();
        if (new_page) {
            uint64_t flags = PAGE_PRESENT | PAGE_WRITE;
            if (user) flags |= PAGE_USER;
            paging_map(fault_addr & ~0xFFFULL, new_page, flags);
            return; /* Resume execution */
        }
    }

    /* Unhandleable fault */
    char msg[256];
    snprintf(msg, sizeof(msg),
             "Page fault at 0x%llx (err=0x%llx, %s%s%s%s)",
             fault_addr, error_code,
             present ? "protection " : "not-present ",
             write ? "write " : "read ",
             user ? "user " : "kernel ",
             instr_fetch ? "ifetch" : "");

    kernel_panic(msg);
}
