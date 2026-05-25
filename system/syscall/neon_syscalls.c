/*
 * NeonOS – Custom System Calls (NeonOS-specific extensions)
 *
 * These syscalls are NOT in the Linux ABI table.
 * They live in the "NeonOS reserved" range: 400–499.
 *
 * SYS_NEON_INFO      = 400  – Query OS / hardware info
 * SYS_NEON_SANDBOX   = 401  – Manage sandbox levels per-process
 * SYS_NEON_CRYPTO    = 402  – Kernel-accelerated crypto operations
 * SYS_NEON_PERF      = 403  – Performance counters & profiling
 * SYS_NEON_CAPABILITY= 404  – Fine-grained capability management
 * SYS_NEON_SEAL      = 405  – Seal a memory region (immutable)
 * SYS_NEON_LOG       = 406  – Write to secure kernel audit log
 */

#include "neon_syscalls.h"
#include "../../kernel/core/kernel.h"
#include "../../kernel/memory/heap.h"
#include "../../kernel/memory/paging.h"
#include "../../kernel/process/process.h"
#include "../../kernel/process/scheduler.h"
#include "../security/crypto.h"

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_INFO (400)
   Query real-time OS and hardware state.
   ───────────────────────────────────────────────────────────────── */

#define NEON_INFO_VERSION    0   /* kernel version string            */
#define NEON_INFO_MEMORY     1   /* RAM usage stats                  */
#define NEON_INFO_CPU        2   /* CPU model, cores, freq           */
#define NEON_INFO_UPTIME     3   /* system uptime in milliseconds    */
#define NEON_INFO_PROCESSES  4   /* process count by state           */
#define NEON_INFO_SECURITY   5   /* active security features         */
#define NEON_INFO_ENTROPY    6   /* CSPRNG entropy pool level        */

typedef struct neon_version_info {
    char     sysname[32];        /* "NeonOS"                         */
    char     release[16];        /* "1.0.0"                          */
    char     codename[32];       /*                         */
    uint32_t major, minor, patch;
    uint64_t build_timestamp;
} neon_version_info_t;

typedef struct neon_memory_info {
    uint64_t total_phys;         /* bytes                            */
    uint64_t free_phys;
    uint64_t total_virt;
    uint64_t used_virt;
    uint64_t heap_used;
    uint64_t heap_free;
    uint64_t page_size;
    uint64_t swap_total;
    uint64_t swap_free;
} neon_memory_info_t;

typedef struct neon_cpu_info {
    char     vendor[16];
    char     model[64];
    uint32_t physical_cores;
    uint32_t logical_cores;
    uint64_t base_freq_hz;
    uint64_t max_freq_hz;
    uint64_t cache_l1;
    uint64_t cache_l2;
    uint64_t cache_l3;
    uint32_t features;           /* bit flags: SSE4/AVX/AES-NI etc. */
} neon_cpu_info_t;

#define CPU_FEAT_SSE4   (1 << 0)
#define CPU_FEAT_AVX2   (1 << 1)
#define CPU_FEAT_AVX512 (1 << 2)
#define CPU_FEAT_AESNI  (1 << 3)
#define CPU_FEAT_RDRAND (1 << 4)
#define CPU_FEAT_SHA    (1 << 5)

typedef struct neon_security_info {
    bool kaslr_enabled;
    bool smep_enabled;
    bool smap_enabled;
    bool nx_enabled;
    bool stack_canaries;
    bool seccomp_available;
    bool mac_enabled;
    uint8_t sandbox_level;       /* current process sandbox level    */
    uint32_t capabilities;       /* current process capabilities     */
} neon_security_info_t;

typedef struct neon_process_info {
    uint32_t total;
    uint32_t running;
    uint32_t sleeping;
    uint32_t blocked;
    uint32_t zombie;
    uint32_t max_pid;
} neon_process_info_t;

long sys_neon_info(int query_type, void __user *out_buf, size_t buf_size) {
    if (!out_buf) return -EINVAL;

    union {
        neon_version_info_t  ver;
        neon_memory_info_t   mem;
        neon_cpu_info_t      cpu;
        neon_security_info_t sec;
        neon_process_info_t  proc;
        uint64_t             uptime;
        uint32_t             entropy;
    } info;
    size_t info_size = 0;

    memset(&info, 0, sizeof(info));

    switch (query_type) {
    case NEON_INFO_VERSION:
        strncpy(info.ver.sysname,   "NeonOS",  31);
        strncpy(info.ver.release,   "1.0.0",   15);
        strncpy(info.ver.codename,  , 31);
        info.ver.major = 1; info.ver.minor = 0; info.ver.patch = 0;
        info.ver.build_timestamp = kernel_build_timestamp();
        info_size = sizeof(neon_version_info_t);
        break;

    case NEON_INFO_MEMORY: {
        extern uint64_t pmm_total_pages(void);
        extern uint64_t pmm_free_pages(void);
        size_t heap_used, heap_free, heap_total;
        heap_get_stats(&heap_total, &heap_used, &heap_free);
        info.mem.total_phys = pmm_total_pages() * PAGE_SIZE;
        info.mem.free_phys  = pmm_free_pages()  * PAGE_SIZE;
        info.mem.heap_used  = heap_used;
        info.mem.heap_free  = heap_free;
        info.mem.page_size  = PAGE_SIZE;
        info_size = sizeof(neon_memory_info_t);
        break;
    }

    case NEON_INFO_CPU: {
        /* Read CPUID leaves */
        uint32_t eax, ebx, ecx, edx;
        cpuid(0, &eax, &ebx, &ecx, &edx);
        /* Vendor string is in EBX:EDX:ECX */
        memcpy(info.cpu.vendor,     &ebx, 4);
        memcpy(info.cpu.vendor + 4, &edx, 4);
        memcpy(info.cpu.vendor + 8, &ecx, 4);

        /* Brand string from leaves 0x80000002-4 */
        uint32_t brand[12];
        for (int i = 0; i < 3; i++)
            cpuid(0x80000002 + i,
                  &brand[i*4], &brand[i*4+1], &brand[i*4+2], &brand[i*4+3]);
        memcpy(info.cpu.model, brand, sizeof(brand));

        cpuid(1, &eax, &ebx, &ecx, &edx);
        info.cpu.logical_cores = (ebx >> 16) & 0xFF;
        if (ecx & (1 << 25)) info.cpu.features |= CPU_FEAT_AESNI;
        if (ecx & (1 << 30)) info.cpu.features |= CPU_FEAT_RDRAND;

        cpuid(7, &eax, &ebx, &ecx, &edx);
        if (ebx & (1 << 5))  info.cpu.features |= CPU_FEAT_AVX2;
        if (ebx & (1 << 16)) info.cpu.features |= CPU_FEAT_AVX512;
        if (ebx & (1 << 29)) info.cpu.features |= CPU_FEAT_SHA;

        info_size = sizeof(neon_cpu_info_t);
        break;
    }

    case NEON_INFO_UPTIME:
        info.uptime = kernel_uptime();   /* milliseconds */
        info_size   = sizeof(uint64_t);
        break;

    case NEON_INFO_PROCESSES:
        process_get_stats(&info.proc.total,   &info.proc.running,
                          &info.proc.sleeping, &info.proc.blocked,
                          &info.proc.zombie,   &info.proc.max_pid);
        info_size = sizeof(neon_process_info_t);
        break;

    case NEON_INFO_SECURITY: {
        extern bool kaslr_active(void);
        info.sec.kaslr_enabled  = kaslr_active();
        info.sec.smep_enabled   = cpu_has_smep();
        info.sec.smap_enabled   = cpu_has_smap();
        info.sec.nx_enabled     = cpu_has_nx();
        info.sec.stack_canaries = true;
        info.sec.seccomp_available = true;
        info.sec.mac_enabled    = true;
        info.sec.sandbox_level  = get_current_process()->sandbox_level;
        info.sec.capabilities   = get_current_process()->capabilities;
        info_size = sizeof(neon_security_info_t);
        break;
    }

    case NEON_INFO_ENTROPY:
        info.entropy = csprng_entropy_bits();
        info_size    = sizeof(uint32_t);
        break;

    default:
        return -EINVAL;
    }

    if (buf_size < info_size) return -ERANGE;
    return copy_to_user(out_buf, &info, info_size) ? -EFAULT : (long)info_size;
}

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_SANDBOX (401)
   Adjust the sandbox level of the calling process.
   Levels can only go UP (sandboxing is irreversible in one call).
   ───────────────────────────────────────────────────────────────── */

#define SANDBOX_L0_FULL        0  /* root: no restrictions           */
#define SANDBOX_L1_NORAWNETS   1  /* no raw sockets, no ptrace       */
#define SANDBOX_L2_NOFORK      2  /* restricted FS, no fork          */
#define SANDBOX_L3_SECCOMP     3  /* seccomp + namespaces            */

#define SANDBOX_OP_SET    0       /* raise to given level            */
#define SANDBOX_OP_GET    1       /* query current level             */
#define SANDBOX_OP_EXEC   2       /* set level for next exec()       */

long sys_neon_sandbox(int op, uint8_t level) {
    process_t *proc = get_current_process();

    switch (op) {
    case SANDBOX_OP_GET:
        return proc->sandbox_level;

    case SANDBOX_OP_SET:
        if (level > SANDBOX_L3_SECCOMP)     return -EINVAL;
        if (level < proc->sandbox_level)    return -EPERM;   /* no downgrade */

        /* Applying level 3 requires losing some capabilities first */
        if (level == SANDBOX_L3_SECCOMP) {
            proc->capabilities &= ~(CAP_NET_RAW | CAP_SYS_PTRACE |
                                    CAP_SYS_ADMIN | CAP_SYS_MODULE);
            seccomp_apply_default_filter(proc);
            namespace_isolate(proc, NS_PID | NS_NET | NS_MNT);
        } else if (level == SANDBOX_L2_NOFORK) {
            proc->capabilities &= ~(CAP_SYS_PTRACE | CAP_NET_RAW);
            proc->flags |= PROC_NO_FORK;
        } else if (level == SANDBOX_L1_NORAWNETS) {
            proc->capabilities &= ~CAP_NET_RAW;
        }

        proc->sandbox_level = level;

        /* Audit the sandbox change */
        audit_log(AUDIT_SANDBOX_CHANGE, proc->pid, level);
        return 0;

    case SANDBOX_OP_EXEC:
        proc->sandbox_level_on_exec = level;
        return 0;

    default:
        return -EINVAL;
    }
}

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_CRYPTO (402)
   Kernel-accelerated cryptographic primitives.
   Avoids user-space overhead and provides AES-NI / SHA extensions.
   ───────────────────────────────────────────────────────────────── */

#define NEON_CRYPTO_SHA256       0
#define NEON_CRYPTO_SHA512       1
#define NEON_CRYPTO_BLAKE3       2
#define NEON_CRYPTO_AES256GCM_ENC 3
#define NEON_CRYPTO_AES256GCM_DEC 4
#define NEON_CRYPTO_CHACHA20     5
#define NEON_CRYPTO_ARGON2ID     6
#define NEON_CRYPTO_RANDOM       7  /* fill buffer with CSPRNG bytes */

#define CRYPTO_MAX_INPUT   (16 * 1024 * 1024)  /* 16 MB             */
#define CRYPTO_MAX_KEY     64
#define CRYPTO_MAX_IV      32
#define CRYPTO_MAX_TAG     32
#define CRYPTO_MAX_OUT     (CRYPTO_MAX_INPUT + CRYPTO_MAX_TAG)

typedef struct neon_crypto_req {
    const void __user *in;
    size_t             in_len;
    void __user       *out;
    size_t             out_len;       /* filled by kernel on return   */
    const uint8_t __user *key;
    uint32_t           key_len;
    const uint8_t __user *iv;
    uint32_t           iv_len;
    uint8_t __user    *tag;           /* for AEAD: 16 bytes           */
    uint32_t           tag_len;
    const uint8_t __user *aad;        /* AEAD additional data         */
    uint32_t           aad_len;
    /* Argon2id parameters */
    uint32_t           time_cost;
    uint32_t           memory_cost;   /* KiB                          */
    uint32_t           parallelism;
    uint32_t           hash_len;
} neon_crypto_req_t;

long sys_neon_crypto(int algo, neon_crypto_req_t __user *ureq) {
    neon_crypto_req_t req;
    if (copy_from_user(&req, ureq, sizeof(req))) return -EFAULT;

    /* Bounds checks */
    if (req.in_len  > CRYPTO_MAX_INPUT) return -E2BIG;
    if (req.key_len > CRYPTO_MAX_KEY)   return -EINVAL;
    if (req.iv_len  > CRYPTO_MAX_IV)    return -EINVAL;

    uint8_t *kbuf_in  = NULL;
    uint8_t *kbuf_out = NULL;
    uint8_t  kkey[CRYPTO_MAX_KEY]  = {0};
    uint8_t  kiv[CRYPTO_MAX_IV]    = {0};
    uint8_t  ktag[CRYPTO_MAX_TAG]  = {0};
    uint8_t *kaad = NULL;
    long ret = 0;

    /* Copy inputs to kernel buffers */
    if (req.in_len) {
        kbuf_in = (uint8_t *)kmalloc(req.in_len);
        if (!kbuf_in) { ret = -ENOMEM; goto done; }
        if (copy_from_user(kbuf_in, req.in, req.in_len))
            { ret = -EFAULT; goto done; }
    }

    size_t out_max = (algo >= NEON_CRYPTO_AES256GCM_ENC) ?
                      req.in_len + CRYPTO_MAX_TAG : 64;
    kbuf_out = (uint8_t *)kmalloc(out_max);
    if (!kbuf_out) { ret = -ENOMEM; goto done; }

    if (req.key_len && copy_from_user(kkey, req.key, req.key_len))
        { ret = -EFAULT; goto done; }
    if (req.iv_len && copy_from_user(kiv, req.iv, req.iv_len))
        { ret = -EFAULT; goto done; }
    if (req.aad_len) {
        kaad = (uint8_t *)kmalloc(req.aad_len);
        if (!kaad) { ret = -ENOMEM; goto done; }
        if (copy_from_user(kaad, req.aad, req.aad_len))
            { ret = -EFAULT; goto done; }
    }

    size_t out_len = 0;

    switch (algo) {
    case NEON_CRYPTO_SHA256:
        crypto_sha256(kbuf_in, req.in_len, kbuf_out);
        out_len = 32;
        break;

    case NEON_CRYPTO_SHA512:
        crypto_sha512(kbuf_in, req.in_len, kbuf_out);
        out_len = 64;
        break;

    case NEON_CRYPTO_BLAKE3:
        crypto_blake3(kbuf_in, req.in_len, kbuf_out, 32);
        out_len = 32;
        break;

    case NEON_CRYPTO_AES256GCM_ENC:
        if (req.key_len != 32 || req.iv_len < 12)
            { ret = -EINVAL; goto done; }
        ret = crypto_aes256gcm_encrypt(kbuf_in, req.in_len,
                                        kaad, req.aad_len,
                                        kkey, kiv,
                                        kbuf_out, &out_len,
                                        ktag);
        if (ret < 0) goto done;
        if (copy_to_user(req.tag, ktag, 16)) { ret = -EFAULT; goto done; }
        break;

    case NEON_CRYPTO_AES256GCM_DEC:
        if (req.key_len != 32 || req.iv_len < 12 || req.tag_len < 16)
            { ret = -EINVAL; goto done; }
        if (copy_from_user(ktag, req.tag, 16)) { ret = -EFAULT; goto done; }
        ret = crypto_aes256gcm_decrypt(kbuf_in, req.in_len,
                                        kaad, req.aad_len,
                                        kkey, kiv, ktag,
                                        kbuf_out, &out_len);
        if (ret == -EBADMSG) goto done;  /* authentication failure   */
        break;

    case NEON_CRYPTO_CHACHA20:
        if (req.key_len != 32 || req.iv_len < 12)
            { ret = -EINVAL; goto done; }
        crypto_chacha20(kbuf_in, req.in_len, kkey, kiv, kbuf_out);
        out_len = req.in_len;
        break;

    case NEON_CRYPTO_ARGON2ID: {
        if (!req.key /* password */ || !req.iv /* salt */)
            { ret = -EINVAL; goto done; }
        uint32_t hlen = req.hash_len ? req.hash_len : 32;
        if (hlen > 64) hlen = 64;
        ret = crypto_argon2id(kkey, req.key_len,
                               kiv,  req.iv_len,
                               req.time_cost   ? req.time_cost   : 3,
                               req.memory_cost ? req.memory_cost : 65536,
                               req.parallelism ? req.parallelism : 4,
                               kbuf_out, hlen);
        out_len = (ret >= 0) ? hlen : 0;
        if (ret < 0) goto done;
        ret = 0;
        break;
    }

    case NEON_CRYPTO_RANDOM:
        if (req.in_len == 0 || req.in_len > out_max)
            { ret = -EINVAL; goto done; }
        csprng_fill(kbuf_out, req.in_len);
        out_len = req.in_len;
        break;

    default:
        ret = -ENOSYS;
        goto done;
    }

    /* Write output back to user */
    if (out_len > req.out_len) { ret = -ERANGE; goto done; }
    if (copy_to_user(req.out, kbuf_out, out_len)) { ret = -EFAULT; goto done; }

    /* Patch out_len into the request struct so caller knows the size */
    uint64_t out_len_u = out_len;
    if (copy_to_user(&ureq->out_len, &out_len_u, sizeof(out_len_u)))
        { ret = -EFAULT; goto done; }

    ret = (long)out_len;

done:
    /* Wipe sensitive key material from kernel stack / heap */
    if (kbuf_in)  { memset(kbuf_in,  0, req.in_len); kfree(kbuf_in);  }
    if (kbuf_out) { memset(kbuf_out, 0, out_max);    kfree(kbuf_out); }
    if (kaad)     { kfree(kaad); }
    memset(kkey, 0, CRYPTO_MAX_KEY);
    memset(kiv,  0, CRYPTO_MAX_IV);
    memset(ktag, 0, CRYPTO_MAX_TAG);
    return ret;
}

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_PERF (403)
   Hardware performance counter access and kernel profiling API.
   ───────────────────────────────────────────────────────────────── */

#define PERF_EVENT_CPU_CYCLES      0
#define PERF_EVENT_INSTRUCTIONS    1
#define PERF_EVENT_CACHE_REFS      2
#define PERF_EVENT_CACHE_MISSES    3
#define PERF_EVENT_BRANCHES        4
#define PERF_EVENT_BRANCH_MISSES   5
#define PERF_EVENT_CONTEXT_SWITCHES 6
#define PERF_EVENT_PAGE_FAULTS     7

#define PERF_OP_START   0
#define PERF_OP_STOP    1
#define PERF_OP_READ    2
#define PERF_OP_RESET   3

typedef struct neon_perf_counter {
    uint32_t event_id;
    uint64_t value;
    uint64_t time_enabled;   /* nanoseconds                         */
    uint64_t time_running;
} neon_perf_counter_t;

long sys_neon_perf(int op, uint32_t event_id,
                    neon_perf_counter_t __user *out) {
    /* Require CAP_SYS_ADMIN or CAP_PERF for hardware counters */
    if (!(get_current_process()->capabilities & (CAP_SYS_ADMIN | CAP_PERF)))
        return -EPERM;

    switch (op) {
    case PERF_OP_START:
        return pmu_counter_start(event_id);

    case PERF_OP_STOP:
        return pmu_counter_stop(event_id);

    case PERF_OP_READ: {
        neon_perf_counter_t kc;
        int err = pmu_counter_read(event_id, &kc.value,
                                    &kc.time_enabled,
                                    &kc.time_running);
        if (err) return err;
        kc.event_id = event_id;
        return copy_to_user(out, &kc, sizeof(kc)) ? -EFAULT : 0;
    }

    case PERF_OP_RESET:
        return pmu_counter_reset(event_id);

    default:
        return -EINVAL;
    }
}

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_CAPABILITY (404)
   Fine-grained capability manipulation (NeonOS CAP_* model).
   ───────────────────────────────────────────────────────────────── */

#define CAP_OP_GET       0
#define CAP_OP_DROP      1   /* drop permanently from effective set  */
#define CAP_OP_CHECK     2   /* does current process have cap?       */
#define CAP_OP_GET_PID   3   /* query caps of another process (root) */

long sys_neon_capability(int op, uint32_t cap_mask, pid_t pid) {
    process_t *proc = get_current_process();

    switch (op) {
    case CAP_OP_GET:
        return proc->capabilities;

    case CAP_OP_DROP:
        /* Cannot re-gain dropped capabilities */
        proc->capabilities &= ~cap_mask;
        audit_log(AUDIT_CAP_DROP, proc->pid, cap_mask);
        return 0;

    case CAP_OP_CHECK:
        return (proc->capabilities & cap_mask) == cap_mask ? 1 : 0;

    case CAP_OP_GET_PID: {
        if (!(proc->capabilities & CAP_SYS_ADMIN)) return -EPERM;
        process_t *target = process_find(pid);
        if (!target) return -ESRCH;
        return target->capabilities;
    }

    default:
        return -EINVAL;
    }
}

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_SEAL (405)
   Mark a virtual memory region as immutable after this point.
   Once sealed, neither the calling process nor root can write to it.
   Useful for sealing compiled code pages, configuration, keys.
   ───────────────────────────────────────────────────────────────── */

long sys_neon_seal(const void __user *addr, size_t len) {
    if (!addr || len == 0) return -EINVAL;

    uint64_t start = ALIGN_DOWN((uint64_t)addr, PAGE_SIZE);
    uint64_t end   = ALIGN((uint64_t)addr + len, PAGE_SIZE);

    if (end <= start || end > USER_SPACE_END) return -EINVAL;

    process_t *proc = get_current_process();

    for (uint64_t va = start; va < end; va += PAGE_SIZE) {
        int err = paging_set_sealed(proc->page_dir, va);
        if (err) return err;
    }

    audit_log(AUDIT_MEM_SEAL, proc->pid, (uint64_t)len);
    return 0;
}

/* ─────────────────────────────────────────────────────────────────
   SYS_NEON_LOG (406)
   Write a record to the kernel audit / tamper-evident log.
   Unprivileged processes can write at severity INFO only.
   ───────────────────────────────────────────────────────────────── */

#define NEON_LOG_DEBUG    0
#define NEON_LOG_INFO     1
#define NEON_LOG_WARNING  2
#define NEON_LOG_ERROR    3
#define NEON_LOG_CRITICAL 4
#define NEON_LOG_AUDIT    5   /* requires CAP_AUDIT                  */

#define NEON_LOG_MAX_MSG  1024

long sys_neon_log(uint8_t severity, const char __user *msg, size_t msg_len) {
    if (msg_len == 0 || msg_len > NEON_LOG_MAX_MSG) return -EINVAL;

    process_t *proc = get_current_process();

    /* Severity gate: WARNING and above require elevated caps */
    if (severity >= NEON_LOG_WARNING &&
        !(proc->capabilities & (CAP_SYS_ADMIN | CAP_AUDIT))) {
        return -EPERM;
    }
    if (severity == NEON_LOG_AUDIT &&
        !(proc->capabilities & CAP_AUDIT)) {
        return -EPERM;
    }

    char *kmsg = (char *)kmalloc(msg_len + 1);
    if (!kmsg) return -ENOMEM;

    if (copy_from_user(kmsg, msg, msg_len)) {
        kfree(kmsg);
        return -EFAULT;
    }
    kmsg[msg_len] = '\0';

    /* Sanitize: replace non-printable chars (except newline) */
    for (size_t i = 0; i < msg_len; i++) {
        if (kmsg[i] != '\n' && (kmsg[i] < 0x20 || kmsg[i] > 0x7e))
            kmsg[i] = '?';
    }

    static const char *sev_str[] = {
        "DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "AUDIT"
    };

    kernel_log(severity, "[pid %d uid %d] [%s] %s",
               proc->pid, proc->uid,
               sev_str[severity < 6 ? severity : 1],
               kmsg);

    kfree(kmsg);
    return 0;
}

/* ─────────────────────────────────────────────────────────────────
   Dispatch table – register into syscall_dispatch() switch
   ───────────────────────────────────────────────────────────────── */

long neon_syscall_dispatch(uint64_t num,
                            uint64_t a1, uint64_t a2, uint64_t a3,
                            uint64_t a4) {
    switch (num) {
    case 400: return sys_neon_info    ((int)a1, (void __user *)a2, (size_t)a3);
    case 401: return sys_neon_sandbox ((int)a1, (uint8_t)a2);
    case 402: return sys_neon_crypto  ((int)a1, (neon_crypto_req_t __user *)a2);
    case 403: return sys_neon_perf    ((int)a1, (uint32_t)a2,
                                       (neon_perf_counter_t __user *)a3);
    case 404: return sys_neon_capability((int)a1, (uint32_t)a2, (pid_t)a3);
    case 405: return sys_neon_seal    ((const void __user *)a1, (size_t)a2);
    case 406: return sys_neon_log     ((uint8_t)a1, (const char __user *)a2,
                                       (size_t)a3);
    default:  return -ENOSYS;
    }
}
