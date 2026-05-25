#ifndef KERNEL_H
#define KERNEL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* Kernel version */
#define KERNEL_VERSION_MAJOR 1
#define KERNEL_VERSION_MINOR 0
#define KERNEL_VERSION_PATCH 0

/* Memory layout */
#define KERNEL_VIRTUAL_BASE  0xFFFFFFFF80000000ULL
#define KERNEL_PHYSICAL_BASE 0x100000
#define HEAP_START           0xFFFFFFFF90000000ULL
#define HEAP_INITIAL_SIZE    (64 * 1024 * 1024)  /* 64MB */
#define STACK_SIZE           (8 * 1024)           /* 8KB */
#define USER_SPACE_START     0x400000
#define USER_SPACE_END       0x800000000000ULL

/* Multiboot */
#define MULTIBOOT_BOOTLOADER_MAGIC 0x2BADB002

/* VGA colors */
#define VGA_COLOR_BLACK   0
#define VGA_COLOR_BLUE    1
#define VGA_COLOR_GREEN   2
#define VGA_COLOR_CYAN    3
#define VGA_COLOR_RED     4
#define VGA_COLOR_MAGENTA 5
#define VGA_COLOR_BROWN   6
#define VGA_COLOR_WHITE   7
#define VGA_COLOR_BRIGHT  8

/* Kernel states */
typedef enum {
    KERNEL_BOOT    = 0,
    KERNEL_INIT    = 1,
    KERNEL_RUNNING = 2,
    KERNEL_PANIC   = 3,
    KERNEL_SHUTDOWN = 4
} kernel_state_t;

/* Multiboot memory map entry */
typedef struct {
    uint32_t size;
    uint64_t base_addr;
    uint64_t length;
    uint32_t type;
} __attribute__((packed)) mmap_entry_t;

/* Multiboot info */
typedef struct {
    uint32_t flags;
    uint32_t mem_lower;
    uint32_t mem_upper;
    uint32_t boot_device;
    uint32_t cmdline;
    uint32_t mods_count;
    uint32_t mods_addr;
    uint8_t  syms[16];
    uint32_t mmap_length;
    uint32_t mmap_addr;
    uint32_t drives_length;
    uint32_t drives_addr;
    uint32_t config_table;
    uint32_t boot_loader_name;
    uint32_t apm_table;
} __attribute__((packed)) multiboot_info_t;

/* Process ID type */
typedef int32_t pid_t;

/* Serial port */
#define SERIAL_COM1 0x3F8
#define SERIAL_COM2 0x2F8
void serial_init(uint16_t port);
void serial_write_char(char c);
void serial_write_str(const char *str);

/* VGA text console */
void vga_init(void);
void vga_clear(void);
void vga_set_color(uint8_t fg, uint8_t bg);
void vga_putchar(char c);
void vga_print(const char *str);
void vga_printf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Function declarations */
void kernel_main(uint32_t magic, multiboot_info_t *mbi);
void kernel_early_init(multiboot_info_t *mbi);
void kernel_panic(const char *message) __attribute__((noreturn));
kernel_state_t kernel_get_state(void);
uint64_t kernel_uptime(void);

/* Architecture-specific */
static inline void hlt(void) { __asm__ volatile("hlt"); }
static inline void cli(void) { __asm__ volatile("cli"); }
static inline void sti(void) { __asm__ volatile("sti"); }
static inline void nop(void) { __asm__ volatile("nop"); }

/* Utility macros */
#define ALIGN(x, a)        (((x) + (a) - 1) & ~((a) - 1))
#define MIN(a, b)          ((a) < (b) ? (a) : (b))
#define MAX(a, b)          ((a) > (b) ? (a) : (b))
#define ARRAY_SIZE(x)      (sizeof(x) / sizeof((x)[0]))
#define UNUSED(x)          (void)(x)
#define PACKED             __attribute__((packed))
#define NORETURN           __attribute__((noreturn))
#define NOINLINE           __attribute__((noinline))
#define ALWAYS_INLINE      __attribute__((always_inline))

#endif /* KERNEL_H */
