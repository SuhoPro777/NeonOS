/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║     NeonOS - Kernel Security Layer Implementation        ║
 * ║     neon_ksec.c — Kernel-level protection engine         ║
 * ╚══════════════════════════════════════════════════════════╝
 */

#include "neon_ksec.h"
#include "neon_pqc.h"
#include "../core/kernel.h"
#include <string.h>
#include <stddef.h>

/* ── Constants ──────────────────────────────────────────────────────────────*/
#define NEON_MAX_PROCESSES    1024
#define NEON_MAX_MEM_REGIONS  4096
#define NEON_EVENT_RING_SIZE  8192
#define NEON_KERNEL_BASE      0xFFFFFF8000000000ULL  /* x86-64 kernel space */

/* ── Sensitive syscalls that require audit ───────────────────────────────────
 * Linux syscall numbers (x86-64)
 */
#define SYS_READ        0
#define SYS_WRITE       1
#define SYS_OPEN        2
#define SYS_CLOSE       3
#define SYS_PTRACE      101   /* Process tracing — high risk */
#define SYS_SETUID      105   /* Privilege change */
#define SYS_SETGID      106
#define SYS_CLONE       56    /* Fork/thread */
#define SYS_EXECVE      59    /* Execute program */
#define SYS_SOCKET      41    /* Network socket */
#define SYS_CONNECT     42
#define SYS_BIND        49
#define SYS_LISTEN      50
#define SYS_MMAP        9     /* Memory mapping */
#define SYS_MPROTECT    10    /* Memory protection change */
#define SYS_KILL        62    /* Signal sending */
#define SYS_INIT_MODULE 175   /* Kernel module load */
#define SYS_DELETE_MOD  176

/* ── Global security state ──────────────────────────────────────────────────*/
static neon_security_ctx_t  g_sec_ctx;
static neon_process_profile_t g_proc_profiles[NEON_MAX_PROCESSES];
static neon_mem_region_t      g_mem_regions[NEON_MAX_MEM_REGIONS];
static neon_security_event_t  g_event_ring[NEON_EVENT_RING_SIZE];
static int g_event_head = 0;
static int g_event_count = 0;
static bool g_initialized = false;

/* ── Simple hash for integrity check (FNV-1a 64-bit) ───────────────────────*/
static uint64_t fnv1a_64(const uint8_t *data, size_t len)
{
    uint64_t hash = 14695981039346656037ULL;
    for (size_t i = 0; i < len; i++) {
        hash ^= (uint64_t)data[i];
        hash *= 1099511628211ULL;
    }
    return hash;
}

/* ── Timestamp (nanoseconds, simplified) ────────────────────────────────────*/
static uint64_t neon_get_ns(void)
{
    /* In real kernel: use ktime_get_ns() or rdtsc */
    return 0;  /* Placeholder */
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Core initialization
 * ═══════════════════════════════════════════════════════════════════════════*/

int neon_security_init(neon_security_level_t level)
{
    if (g_initialized)
        return -1;

    memset(&g_sec_ctx, 0, sizeof(g_sec_ctx));
    memset(g_proc_profiles, 0, sizeof(g_proc_profiles));
    memset(g_mem_regions, 0, sizeof(g_mem_regions));
    memset(g_event_ring, 0, sizeof(g_event_ring));

    g_sec_ctx.level                = level;
    g_sec_ctx.secure_boot_verified = neon_secure_boot_verify();
    g_sec_ctx.kernel_integrity_ok  = neon_kernel_integrity_check();

    g_initialized = true;

    neon_security_log(0, "INIT",
        g_sec_ctx.kernel_integrity_ok
            ? "NeonOS Security Layer initialized — kernel integrity OK"
            : "NeonOS Security Layer initialized — WARNING: kernel integrity FAILED",
        g_sec_ctx.kernel_integrity_ok ? THREAT_NONE : THREAT_HIGH);

    return 0;
}

void neon_security_shutdown(void)
{
    neon_security_log(0, "SHUTDOWN", "Security layer shutting down", THREAT_NONE);
    g_initialized = false;
}

void neon_security_set_level(neon_security_level_t level)
{
    g_sec_ctx.level = level;
    char msg[128];
    const char *level_names[] = {"PERMISSIVE", "MONITOR", "ENFORCING", "LOCKDOWN"};
    /* snprintf(msg, sizeof(msg), "Security level changed to %s", level_names[level]); */
    neon_security_log(0, "LEVEL_CHANGE", level_names[level], THREAT_NONE);
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Process security
 * ═══════════════════════════════════════════════════════════════════════════*/

static int find_profile_slot(uint32_t pid)
{
    /* First pass: find existing */
    for (int i = 0; i < NEON_MAX_PROCESSES; i++) {
        if (g_proc_profiles[i].pid == pid && pid != 0)
            return i;
    }
    /* Second pass: find empty */
    for (int i = 0; i < NEON_MAX_PROCESSES; i++) {
        if (g_proc_profiles[i].pid == 0)
            return i;
    }
    return -1;
}

int neon_process_register(uint32_t pid, const char *name, uint32_t uid)
{
    int slot = find_profile_slot(pid);
    if (slot < 0)
        return -1;

    neon_process_profile_t *p = &g_proc_profiles[slot];
    memset(p, 0, sizeof(*p));

    p->pid           = pid;
    p->uid           = uid;
    p->is_privileged = (uid == 0);
    p->threat_level  = THREAT_NONE;

    /* Copy name safely */
    int len = 0;
    while (name[len] && len < 255) len++;
    for (int i = 0; i <= len; i++) p->name[i] = name[i];

    /* Default: non-sandboxed, network allowed for root only */
    p->is_sandboxed      = false;
    p->network_allowed   = (uid == 0);
    p->file_write_allowed = true;
    p->mem_limit         = 512ULL * 1024 * 1024;  /* 512 MB default */
    p->cpu_limit_percent = 100;

    g_sec_ctx.active_profiles++;
    return slot;
}

int neon_process_sandbox(uint32_t pid, uint64_t mem_limit, bool net_allow)
{
    int slot = find_profile_slot(pid);
    if (slot < 0) return -1;

    neon_process_profile_t *p = &g_proc_profiles[slot];
    p->is_sandboxed      = true;
    p->mem_limit         = mem_limit;
    p->network_allowed   = net_allow;
    p->file_write_allowed = false;  /* Sandboxed processes cannot write by default */
    p->cpu_limit_percent = 50;

    neon_security_log(pid, "SANDBOX",
        "Process sandboxed — memory and file access restricted", THREAT_NONE);
    return 0;
}

int neon_process_kill_threat(uint32_t pid, const char *reason)
{
    neon_security_log(pid, "KILL_THREAT", reason, THREAT_HIGH);
    g_sec_ctx.killed_processes++;

    int slot = find_profile_slot(pid);
    if (slot >= 0) {
        g_proc_profiles[slot].pid = 0;  /* Release slot */
        g_sec_ctx.active_profiles--;
    }

    /* In real kernel: send_sig(SIGKILL, task, 1); */
    return 0;
}

int neon_process_quarantine(uint32_t pid)
{
    int slot = find_profile_slot(pid);
    if (slot < 0) return -1;

    neon_process_profile_t *p = &g_proc_profiles[slot];
    /* Quarantine = max restrictions, keep running for forensics */
    p->is_sandboxed       = true;
    p->network_allowed    = false;
    p->file_write_allowed = false;
    p->mem_limit          = 32ULL * 1024 * 1024;  /* 32 MB only */
    p->cpu_limit_percent  = 5;
    p->threat_level       = THREAT_CRITICAL;

    neon_security_log(pid, "QUARANTINE",
        "Process quarantined — all access restricted, forensics preserved",
        THREAT_CRITICAL);
    g_sec_ctx.quarantined_processes++;
    return 0;
}

neon_process_profile_t *neon_process_get_profile(uint32_t pid)
{
    int slot = find_profile_slot(pid);
    return (slot >= 0) ? &g_proc_profiles[slot] : NULL;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Syscall filtering
 * ═══════════════════════════════════════════════════════════════════════════*/

/*
 * High-risk syscalls — always audited
 */
static bool is_high_risk_syscall(uint32_t nr)
{
    static const uint32_t risky[] = {
        SYS_PTRACE, SYS_SETUID, SYS_SETGID, SYS_MPROTECT,
        SYS_INIT_MODULE, SYS_DELETE_MOD
    };
    for (int i = 0; i < (int)(sizeof(risky)/sizeof(risky[0])); i++) {
        if (risky[i] == nr) return true;
    }
    return false;
}

neon_syscall_action_t neon_syscall_filter(uint32_t pid, uint32_t syscall_nr,
                                           uint64_t arg1, uint64_t arg2)
{
    (void)arg1; (void)arg2;  /* Used in full implementation */

    neon_process_profile_t *p = neon_process_get_profile(pid);

    /* Unknown process — deny in enforcing/lockdown mode */
    if (!p) {
        if (g_sec_ctx.level >= NEON_SEC_LEVEL_ENFORCING) {
            g_sec_ctx.blocked_syscalls++;
            return SYSCALL_DENY;
        }
        return SYSCALL_ALLOW;
    }

    /* LOCKDOWN: only whitelisted syscalls */
    if (g_sec_ctx.level == NEON_SEC_LEVEL_LOCKDOWN) {
        bool whitelisted = false;
        for (uint32_t i = 0; i < p->syscall_whitelist_count; i++) {
            if (p->syscall_whitelist[i] == syscall_nr) {
                whitelisted = true;
                break;
            }
        }
        if (!whitelisted) {
            g_sec_ctx.blocked_syscalls++;
            p->violation_count++;
            neon_security_log(pid, "SYSCALL_BLOCKED",
                "Non-whitelisted syscall in LOCKDOWN mode", THREAT_HIGH);
            return SYSCALL_DENY;
        }
    }

    /* Sandboxed process checks */
    if (p->is_sandboxed) {
        /* Network socket creation blocked */
        if (syscall_nr == SYS_SOCKET || syscall_nr == SYS_CONNECT ||
            syscall_nr == SYS_BIND) {
            if (!p->network_allowed) {
                g_sec_ctx.blocked_syscalls++;
                p->violation_count++;
                neon_security_log(pid, "NET_BLOCKED",
                    "Sandboxed process attempted network syscall", THREAT_MEDIUM);
                return SYSCALL_DENY;
            }
        }

        /* ptrace blocked for all sandboxed */
        if (syscall_nr == SYS_PTRACE) {
            g_sec_ctx.blocked_syscalls++;
            p->violation_count++;
            neon_security_log(pid, "PTRACE_BLOCKED",
                "Sandboxed process attempted ptrace — possible injection", THREAT_HIGH);
            return SYSCALL_DENY;
        }
    }

    /* Module loading always blocked for non-root in enforcing+ */
    if ((syscall_nr == SYS_INIT_MODULE || syscall_nr == SYS_DELETE_MOD)
         && p->uid != 0 && g_sec_ctx.level >= NEON_SEC_LEVEL_ENFORCING) {
        g_sec_ctx.blocked_syscalls++;
        neon_security_log(pid, "MODULE_BLOCKED",
            "Unprivileged kernel module operation blocked", THREAT_HIGH);
        return SYSCALL_DENY;
    }

    /* Privilege escalation attempt */
    if ((syscall_nr == SYS_SETUID || syscall_nr == SYS_SETGID)
         && p->uid != 0) {
        p->violation_count++;
        neon_security_log(pid, "PRIVESC_ATTEMPT",
            "Unprivileged process attempted setuid/setgid", THREAT_HIGH);
        if (p->violation_count > 5) {
            neon_process_kill_threat(pid, "Repeated privilege escalation attempts");
            return SYSCALL_KILL;
        }
        return SYSCALL_DENY;
    }

    /* High risk syscalls — audit in MONITOR+ */
    if (is_high_risk_syscall(syscall_nr) &&
        g_sec_ctx.level >= NEON_SEC_LEVEL_MONITOR) {
        neon_security_log(pid, "SYSCALL_AUDIT",
            "High-risk syscall audited", THREAT_LOW);
        g_sec_ctx.total_violations++;
        return SYSCALL_AUDIT;
    }

    return SYSCALL_ALLOW;
}

int neon_syscall_whitelist_add(uint32_t pid, uint32_t syscall_nr)
{
    neon_process_profile_t *p = neon_process_get_profile(pid);
    if (!p || p->syscall_whitelist_count >= 64) return -1;
    p->syscall_whitelist[p->syscall_whitelist_count++] = syscall_nr;
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Memory protection
 * ═══════════════════════════════════════════════════════════════════════════*/

static int find_mem_slot(void)
{
    for (int i = 0; i < NEON_MAX_MEM_REGIONS; i++) {
        if (g_mem_regions[i].size == 0) return i;
    }
    return -1;
}

bool neon_mem_is_kernel_space(uintptr_t addr)
{
    return (addr >= NEON_KERNEL_BASE);
}

int neon_mem_protect(uintptr_t addr, size_t size, uint8_t flags, uint32_t pid)
{
    int slot = find_mem_slot();
    if (slot < 0) return -1;

    g_mem_regions[slot].base_addr = addr;
    g_mem_regions[slot].size      = size;
    g_mem_regions[slot].flags     = flags;
    g_mem_regions[slot].owner_pid = pid;
    g_mem_regions[slot].is_kernel = neon_mem_is_kernel_space(addr);
    return 0;
}

int neon_mem_check_access(uintptr_t addr, size_t size, uint8_t requested_flags,
                           uint32_t pid)
{
    /* Kernel space access from userspace = immediate deny */
    if (neon_mem_is_kernel_space(addr) && pid != 0) {
        neon_security_log(pid, "KERNEL_MEM_ACCESS",
            "Userspace process attempted kernel memory access", THREAT_CRITICAL);
        neon_process_kill_threat(pid, "Kernel memory access violation");
        return -1;
    }

    /* Find region */
    for (int i = 0; i < NEON_MAX_MEM_REGIONS; i++) {
        neon_mem_region_t *r = &g_mem_regions[i];
        if (r->size == 0) continue;
        if (addr >= r->base_addr && addr + size <= r->base_addr + r->size) {
            /* Check flags */
            if ((requested_flags & ~r->flags) != 0) {
                neon_security_log(pid, "MEM_ACCESS_VIOLATION",
                    "Memory access permission violation", THREAT_HIGH);
                return -1;
            }
            /* Check owner */
            if (r->owner_pid != pid && r->owner_pid != 0 && !r->is_shared) {
                neon_security_log(pid, "MEM_OWNER_VIOLATION",
                    "Process accessing another process memory", THREAT_HIGH);
                return -1;
            }
            return 0;
        }
    }

    return 0;  /* No explicit rule = allow (open policy) */
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Integrity verification
 * ═══════════════════════════════════════════════════════════════════════════*/

bool neon_kernel_integrity_check(void)
{
    /*
     * PQC-asosida haqiqiy integrlik tekshiruvi:
     *  - CRYSTALS-Dilithium-5 (ML-DSA, FIPS 204) imzosi bilan
     *    kernel .text segmentini tekshiradi
     *  - Kvant kompyuterlar ham bu imzoni soxalashtira olmaydi
     *  - neon_pqc_init() ga bog'liq: boot paytida chaqirilishi kerak
     */
    return neon_pqc_integrity_check();
}

bool neon_secure_boot_verify(void)
{
    /*
     * PQC-asosida Secure Boot tekshiruvi:
     *  - UEFI firmware da saqlangan Dilithium-5 ommaviy kaliti orqali
     *    bootloader va kernel image imzolarini tekshiradi
     *  - Klassik RSA/ECDSA imzolari ham paralel saqlanadi (o'tish davri)
     *  - Muvaffaqiyatli bo'lmasa boot to'xtatiladi (NEON_SEC_LEVEL_LOCKDOWN)
     */
    return neon_pqc_secure_boot_verify();
}

int neon_integrity_hash_region(uintptr_t addr, size_t size, uint8_t *hash_out)
{
    if (!hash_out || !addr || !size) return -1;
    uint64_t h = fnv1a_64((const uint8_t *)addr, size);
    /* Store as 8 bytes */
    for (int i = 0; i < 8; i++) {
        hash_out[i] = (uint8_t)(h >> (i * 8));
    }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════════
 * Event logging
 * ═══════════════════════════════════════════════════════════════════════════*/

void neon_security_log(uint32_t pid, const char *event_type,
                        const char *detail, neon_threat_level_t threat)
{
    neon_security_event_t *ev = &g_event_ring[g_event_head % NEON_EVENT_RING_SIZE];

    ev->timestamp   = neon_get_ns();
    ev->pid         = pid;
    ev->uid         = 0;   /* Filled by caller if needed */
    ev->threat      = threat;
    ev->action_taken = SYSCALL_ALLOW;

    int i;
    for (i = 0; event_type[i] && i < 63; i++) ev->event_type[i] = event_type[i];
    ev->event_type[i] = 0;
    for (i = 0; detail[i] && i < 255; i++) ev->detail[i] = detail[i];
    ev->detail[i] = 0;

    g_event_head = (g_event_head + 1) % NEON_EVENT_RING_SIZE;
    if (g_event_count < NEON_EVENT_RING_SIZE) g_event_count++;

    if (threat >= THREAT_HIGH) {
        g_sec_ctx.total_violations++;
    }
}

int neon_security_get_events(neon_security_event_t *buf, int max_events)
{
    int count = (g_event_count < max_events) ? g_event_count : max_events;
    for (int i = 0; i < count; i++) {
        int idx = (g_event_head - count + i + NEON_EVENT_RING_SIZE) % NEON_EVENT_RING_SIZE;
        buf[i] = g_event_ring[idx];
    }
    return count;
}

neon_security_ctx_t *neon_security_get_ctx(void)
{
    return &g_sec_ctx;
}
