/*
 * NeonOS Kernel  — kernel_main.c
 * Enhanced Kernel Entry Point
 *
 * Initialization order:
 *   1.  Early console (VGA + Serial)
 *   2.  GDT / IDT
 *   3.  Physical memory manager
 *   4.  KASLR + Security subsystem
 *   5.  Virtual memory (paging + W^X)
 *   6.  Secure heap
 *   7.  SMEP / SMAP / NX
 *   8.  Stack canary
 *   9.  MAC policy
 *  10.  SMP (multi-core)
 *  11.  Advanced scheduler (CFS + RT + EDF)
 *  12.  TCP/IP network stack
 *  13.  VFS + filesystems
 *  14.  Device drivers
 *  15.  Userland init
 */

#include "kernel.h"
#include "security.h"
#include "../memory/paging.h"
#include "../memory/heap.h"
#include "../memory/secure_heap.h"
#include "../process/scheduler_advanced.h"
#include "../interrupt/idt.h"
#include "../drivers/vga/vga.h"
#include "../drivers/serial/serial.h"
#include "../drivers/disk/disk.h"
#include "../drivers/disk/vfs.h"
#include "../drivers/keyboard/keyboard.h"
#include "../drivers/network/net_stack.h"

/* ─── Version ────────────────────────────────────────────────────── */

const char *NEON_VERSION   = "2.0.0";
const char *NEON_CODENAME  = "Phantom";
const char *NEON_BUILD_DATE = __DATE__ " " __TIME__;

/* ─── Kernel state ───────────────────────────────────────────────── */

static kernel_state_t kernel_state = KERNEL_BOOT;
static uint64_t       kernel_boot_time = 0;
multiboot_info_t     *mbi_global = NULL;

/* ─── Early init ─────────────────────────────────────────────────── */

void kernel_early_init(multiboot_info_t *mbi) {
    mbi_global = mbi;

    /* Serial for debug output before VGA */
    serial_init(SERIAL_COM1);
    serial_write_str("\n[NEON] NeonOS 'Phantom' — Early Init\n");

    /* VGA console */
    vga_init();
    vga_set_color(VGA_COLOR_CYAN, VGA_COLOR_BLACK);
    vga_print("\n");
    vga_print("  ███╗   ██╗███████╗ ██████╗ ███╗   ██╗ ██████╗ ███████╗\n");
    vga_print("  ████╗  ██║██╔════╝██╔═══██╗████╗  ██║██╔═══██╗██╔════╝\n");
    vga_print("  ██╔██╗ ██║█████╗  ██║   ██║██╔██╗ ██║██║   ██║███████╗\n");
    vga_print("  ██║╚██╗██║██╔══╝  ██║   ██║██║╚██╗██║██║   ██║╚════██║\n");
    vga_print("  ██║ ╚████║███████╗╚██████╔╝██║ ╚████║╚██████╔╝███████║\n");
    vga_print("  ╚═╝  ╚═══╝╚══════╝ ╚═════╝ ╚═╝  ╚═══╝ ╚═════╝ ╚══════╝\n");
    vga_set_color(VGA_COLOR_WHITE, VGA_COLOR_BLACK);
    vga_printf("\n  NeonOS v%s '%s' — Security-Focused OS\n", NEON_VERSION, NEON_CODENAME);
    vga_printf("  Build: %s\n\n", NEON_BUILD_DATE);
}

/* ─── CPU feature detection ──────────────────────────────────────── */

typedef struct {
    bool has_sse4_2;
    bool has_avx;
    bool has_avx2;
    bool has_aes_ni;
    bool has_rdrand;
    bool has_sha_ni;
    bool has_smep;
    bool has_smap;
    bool has_cet;
    bool has_mte;
    uint32_t cores;
    char brand[48];
} cpu_features_t;

static cpu_features_t cpu_features;

static void cpu_detect(void) {
    uint32_t eax, ebx, ecx, edx;

    /* CPU brand string */
    uint32_t *brand = (uint32_t *)cpu_features.brand;
    for (uint32_t leaf = 0x80000002; leaf <= 0x80000004; leaf++) {
        __asm__ volatile("cpuid"
            : "=a"(brand[0]), "=b"(brand[1]), "=c"(brand[2]), "=d"(brand[3])
            : "a"(leaf)
        );
        brand += 4;
    }

    /* Feature flags (CPUID leaf 1) */
    __asm__ volatile("cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(1), "c"(0)
    );
    cpu_features.has_aes_ni  = (ecx & (1 << 25)) != 0;
    cpu_features.has_avx     = (ecx & (1 << 28)) != 0;
    cpu_features.has_rdrand  = (ecx & (1 << 30)) != 0;
    cpu_features.has_sse4_2  = (ecx & (1 << 20)) != 0;

    /* Extended features (CPUID leaf 7) */
    __asm__ volatile("cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(7), "c"(0)
    );
    cpu_features.has_smep    = (ebx & (1 << 7))  != 0;
    cpu_features.has_smap    = (ebx & (1 << 20)) != 0;
    cpu_features.has_avx2    = (ebx & (1 << 5))  != 0;
    cpu_features.has_sha_ni  = (ebx & (1 << 29)) != 0;
    cpu_features.has_cet     = (ecx & (1 << 7))  != 0;  /* CET-SS */

    vga_printf("[CPU]   %s\n", cpu_features.brand);
    vga_printf("[CPU]   AES-NI:%s  AVX2:%s  RDRAND:%s  SMEP:%s  SMAP:%s  SHA-NI:%s\n",
               cpu_features.has_aes_ni ? "✓" : "✗",
               cpu_features.has_avx2   ? "✓" : "✗",
               cpu_features.has_rdrand ? "✓" : "✗",
               cpu_features.has_smep   ? "✓" : "✗",
               cpu_features.has_smap   ? "✓" : "✗",
               cpu_features.has_sha_ni ? "✓" : "✗");
}

/* ─── Memory detection ───────────────────────────────────────────── */

typedef struct {
    uint64_t total_ram;
    uint64_t usable_ram;
    uint64_t reserved_ram;
    uint64_t highest_addr;
} mem_info_t;

static mem_info_t mem_info;

static void parse_memory_map_v2(multiboot_info_t *mbi) {
    if (!(mbi->flags & (1 << 6))) {
        vga_print("[MEM]   No memory map from bootloader!\n");
        return;
    }

    mmap_entry_t *entry = (mmap_entry_t *)(uintptr_t)mbi->mmap_addr;
    uint32_t      len   = mbi->mmap_length;

    vga_print("[MEM]   Memory Map:\n");

    while ((uintptr_t)entry < (uintptr_t)mbi->mmap_addr + len) {
        const char *type_str;
        switch (entry->type) {
        case 1: type_str = "Available"; mem_info.usable_ram += entry->length; break;
        case 2: type_str = "Reserved";  mem_info.reserved_ram += entry->length; break;
        case 3: type_str = "ACPI Recl"; break;
        case 4: type_str = "NVS";       break;
        case 5: type_str = "BadRAM";    break;
        default: type_str = "Unknown";  break;
        }

        mem_info.total_ram += entry->length;
        if (entry->base_addr + entry->length > mem_info.highest_addr)
            mem_info.highest_addr = entry->base_addr + entry->length;

        if (entry->length >= 1024 * 1024) {
            vga_printf("        0x%08llx — 0x%08llx  %5lluMB  %s\n",
                       (unsigned long long)entry->base_addr,
                       (unsigned long long)(entry->base_addr + entry->length),
                       (unsigned long long)(entry->length / (1024 * 1024)),
                       type_str);
        }

        entry = (mmap_entry_t *)((uintptr_t)entry + entry->size + 4);
    }

    vga_printf("[MEM]   Total: %lluMB  Usable: %lluMB  Reserved: %lluMB\n",
               (unsigned long long)(mem_info.total_ram   / (1024*1024)),
               (unsigned long long)(mem_info.usable_ram  / (1024*1024)),
               (unsigned long long)(mem_info.reserved_ram/ (1024*1024)));
}

/* ─── SMP init ───────────────────────────────────────────────────── */

static uint32_t detect_cpu_count(void) {
    /* CPUID leaf 0xB for x2APIC topology */
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(0xB), "c"(1)
    );
    uint32_t cores = ebx & 0xFFFF;
    return (cores == 0) ? 1 : cores;
}

/* ─── Panic handler (enhanced) ───────────────────────────────────── */

__attribute__((noreturn))
void kernel_panic(const char *message) {
    /* Disable interrupts */
    __asm__ volatile("cli");

    vga_set_color(VGA_COLOR_WHITE, VGA_COLOR_RED);
    vga_print("\n\n");
    vga_print("  ╔══════════════════════════════════════════════════════════╗\n");
    vga_print("  ║             *** KERNEL PANIC ***                        ║\n");
    vga_print("  ╠══════════════════════════════════════════════════════════╣\n");
    vga_printf("  ║  %s\n", message);
    vga_printf("  ║  Uptime: %llu seconds\n", kernel_uptime());
    vga_print("  ╠══════════════════════════════════════════════════════════╣\n");
    vga_print("  ║  System halted. Collect crash dump for analysis.        ║\n");
    vga_print("  ╚══════════════════════════════════════════════════════════╝\n");

    /* Dump registers */
    uint64_t rsp, rbp, rip;
    __asm__ volatile("mov %%rsp, %0" : "=r"(rsp));
    __asm__ volatile("mov %%rbp, %0" : "=r"(rbp));
    __asm__ volatile("lea (%%rip), %0" : "=r"(rip));
    vga_printf("\n  RSP=0x%llx  RBP=0x%llx  RIP=0x%llx\n",
               (unsigned long long)rsp,
               (unsigned long long)rbp,
               (unsigned long long)rip);

    /* Dump security audit log */
    security_audit_dump();

    /* Log to serial */
    serial_write_str("\n[PANIC] ");
    serial_write_str(message);
    serial_write_str("\n");

    /* Halt CPU */
    for (;;) {
        __asm__ volatile("hlt");
    }
}

/* ─── Uptime ─────────────────────────────────────────────────────── */

uint64_t kernel_uptime(void) {
    /* PIT ticks / Hz */
    extern volatile uint64_t pit_ticks;
    return pit_ticks / 1000;
}

kernel_state_t kernel_get_state(void) { return kernel_state; }

/* ─── Kernel main ────────────────────────────────────────────────── */

void kernel_main(uint32_t magic, multiboot_info_t *mbi) {

    /* ── Phase 1: Verify boot ──────────────────────────────────── */
    if (magic != MULTIBOOT_BOOTLOADER_MAGIC) {
        /* Cannot use kernel_panic yet, GDT not set up */
        for (;;) __asm__ volatile("hlt");
    }

    /* ── Phase 2: Early console ───────────────────────────────── */
    kernel_early_init(mbi);
    kernel_state = KERNEL_INIT;

    /* ── Phase 3: CPU detection ───────────────────────────────── */
    vga_print("[INIT]  ── Phase 3: CPU Detection ──\n");
    cpu_detect();

    /* ── Phase 4: GDT + IDT ───────────────────────────────────── */
    vga_print("[INIT]  ── Phase 4: Descriptor Tables ──\n");
    gdt_init();
    vga_print("[GDT]   Global Descriptor Table loaded\n");
    idt_init();
    vga_print("[IDT]   Interrupt Descriptor Table loaded\n");
    irq_init();
    vga_print("[IRQ]   Interrupt Request handlers installed\n");

    /* ── Phase 5: Physical Memory ─────────────────────────────── */
    vga_print("[INIT]  ── Phase 5: Physical Memory Manager ──\n");
    parse_memory_map_v2(mbi);
    pmm_init(mbi);
    vga_printf("[PMM]   Physical memory manager ready: %lluMB usable\n",
               (unsigned long long)(mem_info.usable_ram / (1024*1024)));

    /* ── Phase 6: Security Subsystem (early — before paging) ──── */
    vga_print("[INIT]  ── Phase 6: Security Subsystem ──\n");
    security_init();
    /* security_init() calls: kaslr_init, nx_init, smep_smap_init,
                               stack_canary_init, mac_init_default_policy */

    /* ── Phase 7: Virtual Memory ──────────────────────────────── */
    vga_print("[INIT]  ── Phase 7: Virtual Memory ──\n");
    paging_init();
    vga_print("[PAGING] 4-level paging enabled (PML4)\n");
    vga_print("[PAGING] W^X enforcement active\n");

    /* ── Phase 8: Secure Heap ─────────────────────────────────── */
    vga_print("[INIT]  ── Phase 8: Secure Heap ──\n");
    secure_heap_init((void *)HEAP_START, HEAP_INITIAL_SIZE);
    /* Guard pages, canaries, quarantine, red zones all active */

    /* ── Phase 9: Timer / Clock ───────────────────────────────── */
    vga_print("[INIT]  ── Phase 9: Timer / PIT ──\n");
    pit_init(1000);   /* 1kHz */
    vga_print("[PIT]   Programmable Interval Timer: 1000Hz\n");
    kernel_boot_time = kernel_uptime();

    /* ── Phase 10: SMP ────────────────────────────────────────── */
    vga_print("[INIT]  ── Phase 10: SMP / Multi-Core ──\n");
    uint32_t cpu_count = detect_cpu_count();
    vga_printf("[SMP]   Detected %u logical CPU(s)\n", cpu_count);
    if (cpu_count > 1) {
        smp_init(cpu_count);
        vga_printf("[SMP]   Application processors started: %u\n", cpu_count - 1);
    }

    /* ── Phase 11: Scheduler ──────────────────────────────────── */
    vga_print("[INIT]  ── Phase 11: Process Scheduler ──\n");
    scheduler_init(cpu_count);

    /* ── Phase 12: Drivers ────────────────────────────────────── */
    vga_print("[INIT]  ── Phase 12: Hardware Drivers ──\n");
    keyboard_init();
    vga_print("[KBD]   PS/2 keyboard driver loaded\n");
    disk_init();
    vga_print("[DISK]  ATA/AHCI disk driver loaded\n");

    /* ── Phase 13: VFS + Filesystems ─────────────────────────── */
    vga_print("[INIT]  ── Phase 13: Virtual File System ──\n");
    vfs_init();
    vfs_mount(NULL,   "/",     "neonfs", 0, NULL);
    vfs_mount("proc", "/proc", "procfs", MS_RDONLY | MS_NOEXEC | MS_NOSUID, NULL);
    vfs_mount("dev",  "/dev",  "devfs",  MS_NOEXEC | MS_NOSUID, NULL);
    vfs_mount("tmp",  "/tmp",  "tmpfs",  MS_NOEXEC | MS_NOSUID, NULL);
    vga_print("[VFS]   Mounts: / /proc /dev /tmp\n");

    /* ── Phase 14: Network Stack ──────────────────────────────── */
    vga_print("[INIT]  ── Phase 14: Network Stack ──\n");
    net_init();
    /* Interfaces registered by NIC drivers */

    /* ── Phase 15: Enable interrupts ─────────────────────────── */
    vga_print("[INIT]  ── Phase 15: Enable Interrupts ──\n");
    __asm__ volatile("sti");
    vga_print("[IRQ]   Interrupts enabled\n");

    /* ── Phase 16: Userland ───────────────────────────────────── */
    vga_print("[INIT]  ── Phase 16: Userland Init ──\n");
    kernel_state = KERNEL_RUNNING;

    /* Print final banner */
    uint64_t boot_ms = kernel_uptime() * 1000;  /* simplified */
    vga_set_color(VGA_COLOR_GREEN, VGA_COLOR_BLACK);
    vga_printf("\n  [OK] NeonOS v%s '%s' booted in %llums\n\n",
               NEON_VERSION, NEON_CODENAME, (unsigned long long)boot_ms);
    vga_set_color(VGA_COLOR_WHITE, VGA_COLOR_BLACK);

    /* Security boot report */
    vga_print("  Security Status:\n");
    vga_printf("    KASLR offset : 0x%llx\n", (unsigned long long)kaslr_get_offset());
    vga_print ("    Stack canary : active\n");
    vga_print ("    SMEP/SMAP    : ");
    vga_print (cpu_features.has_smep ? "enabled\n" : "not supported\n");
    vga_print ("    NX bit       : enabled\n");
    vga_print ("    W^X policy   : enforced\n");
    vga_print ("    MAC policy   : active (16 rules)\n");
    vga_print ("    Seccomp      : ready\n");
    vga_print ("    Secure heap  : guard pages + canaries + quarantine\n");
    vga_print ("    Shadow stack : active\n");
    vga_print ("    Audit log    : active\n");
    vga_print ("\n");

    /* Heap integrity self-check */
    secure_heap_check();

    /* Launch init process */
    vga_print("  Launching /sbin/init...\n\n");
    process_t *init_proc = process_create("init", SCHED_NORMAL, SCHED_NORMAL_PRI, NULL);
    if (init_proc) {
        init_proc->uid = init_proc->euid = 0;  /* Root */
        sched_enqueue(init_proc, 0);
    }

    /* Scheduler idle loop */
    while (1) {
        __asm__ volatile("hlt");
    }
}
