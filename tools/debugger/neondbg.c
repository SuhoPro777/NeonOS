/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║   NeonOS — NeonDBG: Kernel Debugger                     ║
 * ║   neondbg.c — GDB-stub + kernel debug interfeysi        ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "neondbg.h"
#include <stdint.h>
#include <string.h>
#include <stdio.h>

/* ── Sozlamalar ─────────────────────────────────────────────────────────── */
#define DBG_MAX_BREAKPOINTS   64
#define DBG_MAX_WATCHPOINTS   32
#define DBG_SERIAL_PORT       0x3F8   /* COM1 */
#define DBG_VERSION           "NeonDBG 2.0"

/* ── Breakpoint tuzilmasi ───────────────────────────────────────────────── */
typedef struct {
    uintptr_t addr;
    uint8_t   orig_byte;   /* INT3 (0xCC) bilan almashtirilgan asl bayt */
    int       active;
    int       hit_count;
    char      name[32];
} neon_breakpoint_t;

/* ── Watchpoint ─────────────────────────────────────────────────────────── */
typedef struct {
    uintptr_t addr;
    size_t    size;       /* 1, 2, 4, 8 bayt */
    int       type;       /* 0=yozish, 1=o'qish+yozish */
    uint64_t  last_val;
    int       active;
} neon_watchpoint_t;

/* ── Registrlar holati (x86_64) ─────────────────────────────────────────── */
typedef struct {
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;
    uint64_t rip, rflags;
    uint64_t cs,  ss,  ds,  es, fs, gs;
} neon_regs_t;

/* ── Global holat ───────────────────────────────────────────────────────── */
static neon_breakpoint_t g_bp[DBG_MAX_BREAKPOINTS];
static neon_watchpoint_t g_wp[DBG_MAX_WATCHPOINTS];
static int g_bp_count = 0, g_wp_count = 0;
static int g_dbg_active = 0;
static neon_regs_t g_saved_regs;

/* ═══════════════════════════════════════════════════════════════════════════
 * Serial port I/O (kernel tashqarisida stub)
 * ═══════════════════════════════════════════════════════════════════════════*/

static void dbg_putchar(char c)
{
    /* COM1 ga yozish */
#ifdef __KERNEL__
    while ((cpu_inb(DBG_SERIAL_PORT + 5) & 0x20) == 0);
    cpu_outb(DBG_SERIAL_PORT, (uint8_t)c);
#else
    putchar(c);
#endif
}

static void dbg_puts(const char *s)
{
    while (*s) dbg_putchar(*s++);
}

static char dbg_getchar(void)
{
#ifdef __KERNEL__
    while ((cpu_inb(DBG_SERIAL_PORT + 5) & 0x01) == 0);
    return (char)cpu_inb(DBG_SERIAL_PORT);
#else
    return (char)getchar();
#endif
}

/* ── Hex formatlash ─────────────────────────────────────────────────────── */
static void dbg_print_hex(uint64_t val, int width)
{
    static const char hex[] = "0123456789abcdef";
    char buf[17] = {0};
    for (int i = 15; i >= 0; i--) {
        buf[i] = hex[val & 0xF];
        val >>= 4;
    }
    dbg_puts("0x");
    dbg_puts(buf + (16 - width));
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Breakpoint boshqaruvi
 * ═══════════════════════════════════════════════════════════════════════════*/

int neondbg_set_breakpoint(uintptr_t addr, const char *name)
{
    if (g_bp_count >= DBG_MAX_BREAKPOINTS) return -1;

    neon_breakpoint_t *bp = &g_bp[g_bp_count];
    bp->addr = addr;
    bp->hit_count = 0;
    bp->active = 1;
    if (name) {
        strncpy(bp->name, name, sizeof(bp->name) - 1);
        bp->name[sizeof(bp->name)-1] = '\0';
    } else {
        snprintf(bp->name, sizeof(bp->name), "bp_%d", g_bp_count);
    }

    /* Asl baytni saqlash va INT3 (0xCC) qo'yish */
#ifdef __KERNEL__
    bp->orig_byte = *(volatile uint8_t *)addr;
    *(volatile uint8_t *)addr = 0xCC;
#else
    bp->orig_byte = 0x90;  /* NOP (user-space simulyatsiya) */
#endif

    dbg_puts("[NeonDBG] Breakpoint o'rnatildi: ");
    dbg_puts(bp->name);
    dbg_puts(" @ ");
    dbg_print_hex(addr, 16);
    dbg_putchar('\n');

    return g_bp_count++;
}

int neondbg_clear_breakpoint(int id)
{
    if (id < 0 || id >= g_bp_count || !g_bp[id].active) return -1;
    neon_breakpoint_t *bp = &g_bp[id];
#ifdef __KERNEL__
    *(volatile uint8_t *)bp->addr = bp->orig_byte;
#endif
    bp->active = 0;
    dbg_puts("[NeonDBG] Breakpoint o'chirildi: "); dbg_puts(bp->name); dbg_putchar('\n');
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Watchpoint boshqaruvi (DR0–DR3 debug registrlari)
 * ═══════════════════════════════════════════════════════════════════════════*/

int neondbg_set_watchpoint(uintptr_t addr, size_t size, int rw)
{
    if (g_wp_count >= DBG_MAX_WATCHPOINTS || g_wp_count >= 4) return -1;

    neon_watchpoint_t *wp = &g_wp[g_wp_count];
    wp->addr = addr; wp->size = size; wp->type = rw; wp->active = 1;

    /* DR0–DR3 ni o'rnatish */
#ifdef __KERNEL__
    uint64_t dr7;
    __asm__ volatile("mov %%dr7, %0" : "=r"(dr7));
    /* g_wp_count-chi watchpoint uchun DR0+n ni yozish */
    switch (g_wp_count) {
        case 0: __asm__ volatile("mov %0, %%dr0" :: "r"(addr)); break;
        case 1: __asm__ volatile("mov %0, %%dr1" :: "r"(addr)); break;
        case 2: __asm__ volatile("mov %0, %%dr2" :: "r"(addr)); break;
        case 3: __asm__ volatile("mov %0, %%dr3" :: "r"(addr)); break;
    }
    /* DR7: global enable, R/W, LEN */
    uint64_t cond = rw ? 3ULL : 1ULL;  /* 01=yozish, 11=o'qish+yozish */
    uint64_t len  = (size == 8) ? 2ULL : (size == 4) ? 3ULL :
                    (size == 2) ? 1ULL : 0ULL;
    int n = g_wp_count;
    dr7 |= (2ULL << (n*2));                   /* Global enable */
    dr7 |= (cond << (16 + n*4));
    dr7 |= (len  << (18 + n*4));
    __asm__ volatile("mov %0, %%dr7" :: "r"(dr7));
#endif

    dbg_puts("[NeonDBG] Watchpoint o'rnatildi @ ");
    dbg_print_hex(addr, 16);
    dbg_putchar('\n');
    return g_wp_count++;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Registrlarni chiqarish
 * ═══════════════════════════════════════════════════════════════════════════*/

void neondbg_dump_regs(void)
{
#ifdef __KERNEL__
    const neon_regs_t *r = &g_saved_regs;
    dbg_puts("╔═══════ NeonDBG Registrlar ═══════╗\n");
    dbg_puts("║ RAX="); dbg_print_hex(r->rax, 16);
    dbg_puts("  RBX="); dbg_print_hex(r->rbx, 16); dbg_puts(" ║\n");
    dbg_puts("║ RCX="); dbg_print_hex(r->rcx, 16);
    dbg_puts("  RDX="); dbg_print_hex(r->rdx, 16); dbg_puts(" ║\n");
    dbg_puts("║ RSI="); dbg_print_hex(r->rsi, 16);
    dbg_puts("  RDI="); dbg_print_hex(r->rdi, 16); dbg_puts(" ║\n");
    dbg_puts("║ RSP="); dbg_print_hex(r->rsp, 16);
    dbg_puts("  RBP="); dbg_print_hex(r->rbp, 16); dbg_puts(" ║\n");
    dbg_puts("║ RIP="); dbg_print_hex(r->rip, 16);
    dbg_puts("  RFL="); dbg_print_hex(r->rflags, 16); dbg_puts(" ║\n");
    dbg_puts("╚══════════════════════════════════╝\n");
#else
    printf("[NeonDBG] Registr dump (kernel rejimida mavjud)\n");
#endif
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Xotira dump
 * ═══════════════════════════════════════════════════════════════════════════*/

void neondbg_hexdump(uintptr_t addr, size_t len)
{
    const uint8_t *p = (const uint8_t *)addr;
    for (size_t i = 0; i < len; i += 16) {
        dbg_print_hex(addr + i, 16); dbg_puts(": ");
        for (size_t j = 0; j < 16 && i+j < len; j++) {
            dbg_print_hex(p[i+j], 2); dbg_putchar(' ');
        }
        dbg_puts(" |");
        for (size_t j = 0; j < 16 && i+j < len; j++) {
            char c = (char)p[i+j];
            dbg_putchar((c >= 32 && c < 127) ? c : '.');
        }
        dbg_puts("|\n");
    }
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Stack trace
 * ═══════════════════════════════════════════════════════════════════════════*/

void neondbg_stack_trace(int depth)
{
    dbg_puts("[NeonDBG] Stack trace:\n");
#ifdef __KERNEL__
    uint64_t *rbp;
    __asm__ volatile("mov %%rbp, %0" : "=r"(rbp));
    for (int i = 0; i < depth && rbp; i++) {
        uint64_t ret_addr = rbp[1];
        dbg_puts("  #"); dbg_print_hex(i, 2);
        dbg_puts(" @ "); dbg_print_hex(ret_addr, 16); dbg_putchar('\n');
        rbp = (uint64_t *)rbp[0];
        if ((uint64_t)rbp < 0xFFFF000000000000ULL) break;
    }
#else
    printf("  (kernel rejimida to'liq stack trace mavjud)\n");
#endif
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Interaktiv debug konsoli
 * ═══════════════════════════════════════════════════════════════════════════*/

static void dbg_read_line(char *buf, int max)
{
    int i = 0;
    char c;
    while (i < max-1 && (c = dbg_getchar()) != '\n' && c != '\r') {
        if (c == '\b' && i > 0) { i--; dbg_putchar('\b'); dbg_putchar(' '); dbg_putchar('\b'); }
        else { buf[i++] = c; dbg_putchar(c); }
    }
    buf[i] = '\0';
    dbg_putchar('\n');
}

void neondbg_console(void)
{
    char cmd[256];
    dbg_puts("\n╔══════════════════════════════════════╗\n");
    dbg_puts("║      " DBG_VERSION " Konsoli           ║\n");
    dbg_puts("║  help — buyruqlar ro'yxati            ║\n");
    dbg_puts("╚══════════════════════════════════════╝\n");

    while (1) {
        dbg_puts("neondbg> ");
        dbg_read_line(cmd, sizeof(cmd));

        if (strcmp(cmd, "help") == 0 || strcmp(cmd, "h") == 0) {
            dbg_puts("  regs     — registrlarni ko'rsatish\n");
            dbg_puts("  stack    — stack trace\n");
            dbg_puts("  bp <hex> — breakpoint o'rnatish\n");
            dbg_puts("  bl       — breakpointlar ro'yxati\n");
            dbg_puts("  c        — davom etish\n");
            dbg_puts("  q        — chiqish\n");
        } else if (strcmp(cmd, "regs") == 0 || strcmp(cmd, "r") == 0) {
            neondbg_dump_regs();
        } else if (strcmp(cmd, "stack") == 0) {
            neondbg_stack_trace(16);
        } else if (strcmp(cmd, "bl") == 0) {
            dbg_puts("Breakpointlar:\n");
            for (int i = 0; i < g_bp_count; i++) {
                if (g_bp[i].active) {
                    dbg_puts("  ["); dbg_print_hex(i, 2); dbg_puts("] ");
                    dbg_puts(g_bp[i].name); dbg_puts(" @ ");
                    dbg_print_hex(g_bp[i].addr, 16);
                    dbg_puts(" ("); dbg_print_hex(g_bp[i].hit_count, 4);
                    dbg_puts(" marta urdi)\n");
                }
            }
        } else if (strncmp(cmd, "bp ", 3) == 0) {
            uintptr_t addr = (uintptr_t)strtoull(cmd+3, NULL, 16);
            neondbg_set_breakpoint(addr, NULL);
        } else if (strcmp(cmd, "c") == 0 || strcmp(cmd, "continue") == 0) {
            dbg_puts("[NeonDBG] Davom etilmoqda...\n");
            break;
        } else if (strcmp(cmd, "q") == 0 || strcmp(cmd, "quit") == 0) {
            dbg_puts("[NeonDBG] Chiqilmoqda.\n");
            break;
        } else if (cmd[0] != '\0') {
            dbg_puts("  Noma'lum buyruq: "); dbg_puts(cmd); dbg_putchar('\n');
        }
    }
}

/* ── Initsializatsiya ────────────────────────────────────────────────────── */
void neondbg_init(void)
{
    memset(g_bp, 0, sizeof(g_bp));
    memset(g_wp, 0, sizeof(g_wp));
    g_bp_count = g_wp_count = 0;
    g_dbg_active = 1;

#ifdef __KERNEL__
    /* COM1 serial portini sozlash: 115200 baud, 8N1 */
    cpu_outb(DBG_SERIAL_PORT + 1, 0x00);  /* Interrupt off */
    cpu_outb(DBG_SERIAL_PORT + 3, 0x80);  /* DLAB on */
    cpu_outb(DBG_SERIAL_PORT + 0, 0x01);  /* 115200 baud */
    cpu_outb(DBG_SERIAL_PORT + 1, 0x00);
    cpu_outb(DBG_SERIAL_PORT + 3, 0x03);  /* 8 bit, 1 stop, no parity */
    cpu_outb(DBG_SERIAL_PORT + 2, 0xC7);  /* FIFO */
#endif

    dbg_puts("[NeonDBG] " DBG_VERSION " tayyorlan\n");
}
