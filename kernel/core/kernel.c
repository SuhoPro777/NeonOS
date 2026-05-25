/*
 * NeonOS Kernel - Main Kernel Core
 * Version: 1.0.0
 * Architecture: x86_64 / ARM64
 */

#include "kernel.h"
#include "main.h"
#include "init.h"
#include "../memory/paging.h"
#include "../memory/heap.h"
#include "../process/scheduler.h"
#include "../interrupt/idt.h"
#include "../drivers/vga/vga.h"
#include "../drivers/serial/serial.h"
#include "../drivers/disk/disk.h"
#include "../drivers/keyboard/keyboard.h"

/* Kernel version information */
const char *NEON_VERSION = "1.0.0";
const char *NEON_CODENAME = "Phantom";
const char *NEON_BUILD_DATE = __DATE__ " " __TIME__;

/* Kernel state */
static kernel_state_t kernel_state = KERNEL_BOOT;

/* Multiboot info pointer */
multiboot_info_t *mbi_global = NULL;

/*
 * kernel_early_init - Very early kernel initialization
 * Called before memory management is set up
 */
void kernel_early_init(multiboot_info_t *mbi) {
    mbi_global = mbi;

    /* Initialize serial console for early debugging */
    serial_init(SERIAL_COM1);
    serial_write_str("NeonOS Kernel Starting...\n");
    serial_write_str("Version: ");
    serial_write_str(NEON_VERSION);
    serial_write_str(" [");
    serial_write_str(NEON_CODENAME);
    serial_write_str("]\n");

    /* Set up VGA early console */
    vga_init();
    vga_print("NeonOS - Booting...\n");
    vga_print("Copyright (C) 2025 NeonOS Project\n\n");
}

/*
 * kernel_main - Main kernel entry point
 */
void kernel_main(uint32_t magic, multiboot_info_t *mbi) {
    /* Verify multiboot magic */
    if (magic != MULTIBOOT_BOOTLOADER_MAGIC) {
        kernel_panic("Invalid multiboot magic number!");
        return;
    }

    /* Early initialization */
    kernel_early_init(mbi);

    /* Parse memory map from multiboot */
    uint64_t total_memory = parse_memory_map(mbi);
    vga_printf("Total RAM: %lluMB\n", total_memory / (1024 * 1024));

    /* Initialize memory management */
    vga_print("[INIT] Memory management...\n");
    pmm_init(mbi);           /* Physical memory manager */
    paging_init();           /* Virtual memory / paging */
    heap_init(HEAP_START, HEAP_INITIAL_SIZE);  /* Kernel heap */

    /* Initialize interrupt handling */
    vga_print("[INIT] Interrupt subsystem...\n");
    gdt_init();
    idt_init();
    irq_init();

    /* Initialize hardware */
    vga_print("[INIT] Hardware drivers...\n");
    pit_init(1000);          /* Programmable Interval Timer - 1000 Hz */
    keyboard_init();
    mouse_init();
    disk_init();
    pci_init();
    usb_init();
    rtc_init();

    /* Initialize filesystems */
    vga_print("[INIT] Filesystem subsystem...\n");
    vfs_init();
    ext4_register();
    fat32_register();
    tmpfs_register();
    mount_root();

    /* Initialize networking */
    vga_print("[INIT] Network stack...\n");
    net_init();
    tcp_init();
    udp_init();
    firewall_init();

    /* Initialize process management */
    vga_print("[INIT] Process management...\n");
    process_init();
    scheduler_init();

    /* Initialize security subsystem */
    vga_print("[INIT] Security subsystem...\n");
    security_init();
    sandbox_init();
    capabilities_init();
    crypto_init();

    /* Start system services */
    vga_print("[INIT] System services...\n");
    syslog_init();
    devfs_init();
    procfs_init();

    /* Load init process */
    vga_print("[INIT] Starting init process...\n");
    kernel_state = KERNEL_RUNNING;

    pid_t init_pid = exec_init("/sbin/init");
    if (init_pid < 0) {
        kernel_panic("Failed to start init process!");
    }

    vga_print("\n[OK] NeonOS boot complete!\n");
    vga_print("     Starting userland...\n\n");

    /* Enable interrupts and start scheduler */
    sti();
    scheduler_start();

    /* Should never reach here */
    kernel_panic("Scheduler returned unexpectedly!");
}

/*
 * kernel_panic - Unrecoverable kernel error
 */
void kernel_panic(const char *message) {
    cli();

    vga_set_color(VGA_COLOR_WHITE, VGA_COLOR_BLUE);
    vga_clear();

    vga_print("\n\n");
    vga_print("  *** NEON OS KERNEL PANIC ***\n");
    vga_print("  ============================\n\n");
    vga_printf("  Error: %s\n\n", message);
    vga_print("  System halted. Please reboot.\n");
    vga_print("\n  Technical Details:\n");

    /* Print stack trace */
    uint64_t rbp;
    __asm__ volatile("mov %%rbp, %0" : "=r"(rbp));
    stack_trace(rbp, 10);

    /* Dump CPU registers */
    dump_registers();

    serial_write_str("KERNEL PANIC: ");
    serial_write_str(message);
    serial_write_str("\n");

    kernel_state = KERNEL_PANIC;

    /* Halt forever */
    for(;;) {
        hlt();
    }
}

/*
 * kernel_get_state - Get current kernel state
 */
kernel_state_t kernel_get_state(void) {
    return kernel_state;
}

/*
 * kernel_uptime - Get kernel uptime in ticks
 */
uint64_t kernel_uptime(void) {
    extern uint64_t system_ticks;
    return system_ticks;
}
