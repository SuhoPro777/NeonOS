/*
 * ╔══════════════════════════════════════════════════════════╗
 * ║     NeonOS - Kernel Security Layer v2.0                  ║
 * ║     Process control | Memory protection | Syscall filter ║
 * ╚══════════════════════════════════════════════════════════╝
 *
 * Kernel qatlamidagi himoya:
 *   - Syscall filtering (seccomp-like)
 *   - Process sandbox isolation
 *   - Memory access control
 *   - Privilege escalation prevention
 *   - Kernel integrity verification
 *   - Attack response (auto-kill, quarantine)
 */

#ifndef NEON_KERNEL_SECURITY_H
#define NEON_KERNEL_SECURITY_H

#include <stdint.h>
#include <stdbool.h>

/* ── Security levels ────────────────────────────────────────────────────────*/
typedef enum {
    NEON_SEC_LEVEL_PERMISSIVE = 0,   /* Log only, do not block */
    NEON_SEC_LEVEL_MONITOR    = 1,   /* Log + alert */
    NEON_SEC_LEVEL_ENFORCING  = 2,   /* Block + log + alert */
    NEON_SEC_LEVEL_LOCKDOWN   = 3,   /* Block all non-whitelisted + quarantine */
} neon_security_level_t;

/* ── Threat categories ──────────────────────────────────────────────────────*/
typedef enum {
    THREAT_NONE           = 0,
    THREAT_LOW            = 1,
    THREAT_MEDIUM         = 2,
    THREAT_HIGH           = 3,
    THREAT_CRITICAL       = 4,
} neon_threat_level_t;

/* ── Syscall action ─────────────────────────────────────────────────────────*/
typedef enum {
    SYSCALL_ALLOW  = 0,
    SYSCALL_AUDIT  = 1,   /* Allow but log */
    SYSCALL_DENY   = 2,   /* Block and log */
    SYSCALL_KILL   = 3,   /* Kill process */
} neon_syscall_action_t;

/* ── Process security profile ───────────────────────────────────────────────*/
typedef struct {
    uint32_t     pid;
    uint32_t     uid;
    uint32_t     gid;
    char         name[256];
    char         cmdline[512];
    bool         is_privileged;
    bool         is_sandboxed;
    bool         network_allowed;
    bool         file_write_allowed;
    uint32_t     syscall_whitelist[64];   /* Allowed syscall numbers */
    uint32_t     syscall_whitelist_count;
    uint64_t     mem_limit;              /* Max memory bytes */
    uint32_t     cpu_limit_percent;      /* Max CPU % */
    neon_threat_level_t threat_level;
    uint64_t     violation_count;
} neon_process_profile_t;

/* ── Memory region protection ───────────────────────────────────────────────*/
typedef struct {
    uintptr_t    base_addr;
    size_t       size;
    uint8_t      flags;        /* NEON_MEM_READ | NEON_MEM_WRITE | NEON_MEM_EXEC */
    uint32_t     owner_pid;
    bool         is_kernel;
    bool         is_shared;
} neon_mem_region_t;

#define NEON_MEM_READ   0x01
#define NEON_MEM_WRITE  0x02
#define NEON_MEM_EXEC   0x04
#define NEON_MEM_SHARED 0x08

/* ── Kernel security context ────────────────────────────────────────────────*/
typedef struct {
    neon_security_level_t level;
    bool                  secure_boot_verified;
    bool                  kernel_integrity_ok;
    uint64_t              total_violations;
    uint64_t              blocked_syscalls;
    uint64_t              killed_processes;
    uint64_t              quarantined_processes;
    uint32_t              active_profiles;
} neon_security_ctx_t;

/* ── Security event ─────────────────────────────────────────────────────────*/
typedef struct {
    uint64_t             timestamp;      /* Nanoseconds since boot */
    uint32_t             pid;
    uint32_t             uid;
    char                 event_type[64];
    char                 detail[256];
    neon_threat_level_t  threat;
    neon_syscall_action_t action_taken;
} neon_security_event_t;

/* ═══════════════════════════════════════════════════════════════════════════
 * Function declarations
 * ═══════════════════════════════════════════════════════════════════════════*/

/* Core init */
int  neon_security_init(neon_security_level_t level);
void neon_security_shutdown(void);
void neon_security_set_level(neon_security_level_t level);

/* Process security */
int  neon_process_register(uint32_t pid, const char *name, uint32_t uid);
int  neon_process_sandbox(uint32_t pid, uint64_t mem_limit, bool net_allow);
int  neon_process_kill_threat(uint32_t pid, const char *reason);
int  neon_process_quarantine(uint32_t pid);
neon_process_profile_t *neon_process_get_profile(uint32_t pid);

/* Syscall filtering */
neon_syscall_action_t neon_syscall_filter(uint32_t pid, uint32_t syscall_nr,
                                           uint64_t arg1, uint64_t arg2);
int neon_syscall_whitelist_add(uint32_t pid, uint32_t syscall_nr);
int neon_syscall_whitelist_remove(uint32_t pid, uint32_t syscall_nr);

/* Memory protection */
int  neon_mem_protect(uintptr_t addr, size_t size, uint8_t flags, uint32_t pid);
int  neon_mem_check_access(uintptr_t addr, size_t size, uint8_t requested_flags,
                            uint32_t pid);
bool neon_mem_is_kernel_space(uintptr_t addr);

/* Integrity verification */
bool neon_kernel_integrity_check(void);
bool neon_secure_boot_verify(void);
int  neon_integrity_hash_region(uintptr_t addr, size_t size, uint8_t *hash_out);

/* Event logging */
void neon_security_log(uint32_t pid, const char *event_type,
                        const char *detail, neon_threat_level_t threat);
int  neon_security_get_events(neon_security_event_t *buf, int max_events);

/* Status */
neon_security_ctx_t *neon_security_get_ctx(void);
void neon_security_print_status(void);

#endif /* NEON_KERNEL_SECURITY_H */
