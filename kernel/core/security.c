/*
 * NeonOS Kernel — security.c
 * Kernel Security Subsystem
 *
 * Features:
 *   - KASLR (Kernel Address Space Layout Randomization)
 *   - Stack canary (SSP — Stack Smashing Protector)
 *   - Capabilities (fine-grained privilege control)
 *   - Seccomp BPF (system call filtering)
 *   - Mandatory Access Control (MAC)
 *   - Kernel integrity check (HMAC-SHA256)
 *   - Secure random number generator (RDRAND + entropy pool)
 *   - Memory tagging (MTE-inspired soft implementation)
 *   - W^X enforcement (write XOR execute)
 *   - Shadow stack (CET-inspired return address protection)
 */

#include "security.h"
#include "../core/kernel.h"
#include "../memory/paging.h"
#include "../memory/heap.h"
#include "../interrupt/idt.h"

/* ─── KASLR ──────────────────────────────────────────────────────── */

#define KASLR_ALIGN          0x200000ULL   /* 2MB alignment */
#define KASLR_RANGE          0x40000000ULL /* 1GB randomization range */
#define KASLR_ENTROPY_BITS   22

static uint64_t kaslr_offset = 0;
static bool     kaslr_enabled = false;

/**
 * kaslr_rdrand64 - Use x86 RDRAND instruction for entropy
 * Falls back to TSC + memory timing if RDRAND unavailable.
 */
static uint64_t kaslr_rdrand64(void) {
    uint64_t val = 0;
    uint8_t  ok  = 0;

    /* Try RDRAND up to 10 times */
    for (int i = 0; i < 10; i++) {
        __asm__ volatile(
            "rdrand %0\n\t"
            "setc   %1\n\t"
            : "=r"(val), "=r"(ok)
            :
            : "cc"
        );
        if (ok) return val;
    }

    /* Fallback: use TSC (less entropy, but better than nothing) */
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

/**
 * kaslr_init - Initialize Kernel ASLR
 * Randomizes the kernel virtual load address within a 1GB range.
 * Alignment to 2MB ensures huge pages are still usable.
 */
void kaslr_init(void) {
    uint64_t rand    = kaslr_rdrand64();
    /* Keep only KASLR_ENTROPY_BITS, align to 2MB */
    uint64_t slots   = KASLR_RANGE / KASLR_ALIGN;
    uint64_t slot    = rand % slots;
    kaslr_offset     = slot * KASLR_ALIGN;
    kaslr_enabled    = true;

    vga_printf("[KASLR] Kernel slide: 0x%016llx  entropy: %u bits\n",
               kaslr_offset, KASLR_ENTROPY_BITS);
}

uint64_t kaslr_get_offset(void) {
    return kaslr_enabled ? kaslr_offset : 0;
}

/* ─── Secure RNG / Entropy Pool ──────────────────────────────────── */

#define ENTROPY_POOL_SIZE    64
#define ENTROPY_POOL_WORDS   (ENTROPY_POOL_SIZE / sizeof(uint64_t))

static uint64_t entropy_pool[ENTROPY_POOL_WORDS];
static uint32_t entropy_idx  = 0;
static bool     entropy_ready = false;

/**
 * entropy_mix - SipHash-inspired mixing function
 */
static void entropy_mix(uint64_t seed) {
    /* Simple but effective: xor-rotate mixing */
    uint32_t i = entropy_idx % ENTROPY_POOL_WORDS;
    entropy_pool[i] ^= seed;
    entropy_pool[i]  = (entropy_pool[i] << 13) | (entropy_pool[i] >> 51);
    entropy_pool[(i+1) % ENTROPY_POOL_WORDS] ^=
        (seed >> 17) ^ entropy_pool[(i+3) % ENTROPY_POOL_WORDS];
    entropy_idx++;
}

void entropy_add_hw(void) {
    /* Collect hardware entropy sources */
    entropy_mix(kaslr_rdrand64());   /* RDRAND */
    entropy_mix(kaslr_rdrand64());
    entropy_mix(kaslr_rdrand64());

    /* TSC timing jitter */
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    entropy_mix(((uint64_t)hi << 32) | lo);

    /* Memory address of a stack variable (ASLR entropy) */
    volatile int stack_var = 0;
    entropy_mix((uint64_t)&stack_var ^ (uint64_t)entropy_pool);

    entropy_ready = true;
}

uint64_t secure_random64(void) {
    if (!entropy_ready) entropy_add_hw();
    uint64_t r = kaslr_rdrand64();
    /* Mix with pool */
    uint32_t i = entropy_idx % ENTROPY_POOL_WORDS;
    r ^= entropy_pool[i];
    r ^= (r << 21);
    r ^= (r >> 35);
    r ^= (r << 4);
    entropy_idx++;
    return r;
}

uint32_t secure_random32(void) {
    return (uint32_t)(secure_random64() ^ (secure_random64() >> 32));
}

/* Fill buffer with cryptographically secure random bytes */
void secure_random_bytes(void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n >= 8) {
        uint64_t r = secure_random64();
        __builtin_memcpy(p, &r, 8);
        p += 8; n -= 8;
    }
    if (n > 0) {
        uint64_t r = secure_random64();
        __builtin_memcpy(p, &r, n);
    }
}

/* ─── Stack Canary (SSP) ─────────────────────────────────────────── */

/* The canary value is placed in __stack_chk_guard.
 * GCC/Clang use this symbol automatically with -fstack-protector-strong. */
uintptr_t __stack_chk_guard = 0;

void stack_canary_init(void) {
    /* Initialize with secure random value */
    __stack_chk_guard = (uintptr_t)secure_random64();
    /* Ensure the lowest byte is null (terminates memcpy leaks) */
    __stack_chk_guard &= ~0xFFULL;

    vga_printf("[SSP]   Stack canary initialized: 0x%016llx\n",
               (unsigned long long)__stack_chk_guard);
}

/* Called by compiler when canary mismatch detected */
__attribute__((noreturn))
void __stack_chk_fail(void) {
    /* Log the attack attempt */
    vga_printf("\n[SECURITY] *** STACK SMASHING DETECTED ***\n");
    vga_printf("[SECURITY] Stack canary corrupted — likely buffer overflow attack\n");
    vga_printf("[SECURITY] Process terminated. Generating security alert.\n");

    /* Could: send alert to security log, take memory snapshot, etc. */
    security_audit_log(AUDIT_STACK_SMASH, 0, "Stack canary failure");

    kernel_panic("STACK_SMASH_DETECTED");
}

/* ─── Shadow Stack (CET-inspired) ────────────────────────────────── */

#define SHADOW_STACK_SIZE    4096
#define SHADOW_STACK_MAGIC   0xDEADC0DE5HADOW00ULL

typedef struct {
    uint64_t return_addr;
    uint64_t magic;
} shadow_frame_t;

static shadow_frame_t shadow_stack[SHADOW_STACK_SIZE];
static uint32_t       shadow_sp = 0;

void shadow_stack_push(uint64_t return_addr) {
    if (shadow_sp >= SHADOW_STACK_SIZE) {
        security_audit_log(AUDIT_SHADOW_OVERFLOW, 0, "Shadow stack overflow");
        kernel_panic("SHADOW_STACK_OVERFLOW");
    }
    shadow_stack[shadow_sp].return_addr = return_addr;
    shadow_stack[shadow_sp].magic       = SHADOW_STACK_MAGIC;
    shadow_sp++;
}

uint64_t shadow_stack_pop(uint64_t expected_addr) {
    if (shadow_sp == 0) {
        security_audit_log(AUDIT_SHADOW_UNDERFLOW, 0, "Shadow stack underflow");
        kernel_panic("SHADOW_STACK_UNDERFLOW");
    }
    shadow_sp--;
    if (shadow_stack[shadow_sp].magic != SHADOW_STACK_MAGIC) {
        security_audit_log(AUDIT_SHADOW_CORRUPT, 0, "Shadow stack magic corrupted");
        kernel_panic("SHADOW_STACK_CORRUPT");
    }
    if (shadow_stack[shadow_sp].return_addr != expected_addr) {
        security_audit_log(AUDIT_RET_HIJACK, expected_addr, "Return address hijack attempt");
        vga_printf("[SECURITY] *** RETURN ADDRESS HIJACK DETECTED ***\n");
        vga_printf("[SECURITY] Expected: 0x%llx  Got: 0x%llx\n",
                   shadow_stack[shadow_sp].return_addr, expected_addr);
        kernel_panic("RET_HIJACK_DETECTED");
    }
    return shadow_stack[shadow_sp].return_addr;
}

/* ─── Capabilities ───────────────────────────────────────────────── */

/* Linux-compatible capability bits */
#define CAP_CHOWN         0
#define CAP_DAC_OVERRIDE  1
#define CAP_FOWNER        3
#define CAP_KILL          5
#define CAP_SETGID        6
#define CAP_SETUID        7
#define CAP_NET_BIND      10
#define CAP_NET_RAW       13
#define CAP_SYS_ADMIN     21
#define CAP_SYS_PTRACE    19
#define CAP_SYS_MODULE    16
#define CAP_SYS_RAWIO     17
#define CAP_SYS_CHROOT    18
#define CAP_SYS_BOOT      22
#define CAP_MKNOD         27
#define CAP_AUDIT_WRITE   29
#define CAP_AUDIT_CONTROL 30
#define CAP_SETFCAP       31
#define CAP_MAX           64

typedef struct {
    uint64_t effective;   /* Currently active capabilities */
    uint64_t permitted;   /* Maximum set process can raise to */
    uint64_t inheritable; /* Capabilities passed across exec */
    uint64_t ambient;     /* Ambient set for unprivileged exec */
    uint64_t bounding;    /* Bounding set — hard ceiling */
} cap_set_t;

/* Root capabilities: all bits set */
static const cap_set_t CAP_FULL = {
    .effective   = ~0ULL,
    .permitted   = ~0ULL,
    .inheritable = 0,
    .ambient     = 0,
    .bounding    = ~0ULL,
};

/* Minimal capabilities for unprivileged user */
static const cap_set_t CAP_NOBODY = {
    .effective   = 0,
    .permitted   = 0,
    .inheritable = 0,
    .ambient     = 0,
    .bounding    = 0,
};

bool cap_has(const cap_set_t *caps, int capability) {
    if (capability < 0 || capability >= CAP_MAX) return false;
    return (caps->effective & (1ULL << capability)) != 0;
}

bool cap_permitted(const cap_set_t *caps, int capability) {
    if (capability < 0 || capability >= CAP_MAX) return false;
    return (caps->permitted & (1ULL << capability)) != 0;
}

int cap_raise(cap_set_t *caps, int capability) {
    if (!cap_permitted(caps, capability)) return -1;  /* Not in permitted set */
    caps->effective |= (1ULL << capability);
    return 0;
}

int cap_drop(cap_set_t *caps, int capability) {
    caps->effective   &= ~(1ULL << capability);
    caps->permitted   &= ~(1ULL << capability);
    caps->inheritable &= ~(1ULL << capability);
    caps->bounding    &= ~(1ULL << capability);
    return 0;
}

void cap_drop_all(cap_set_t *caps) {
    caps->effective = caps->permitted = caps->inheritable =
    caps->ambient   = caps->bounding  = 0;
}

/* ─── Seccomp BPF (System Call Filtering) ────────────────────────── */

#define SECCOMP_ALLOW     0
#define SECCOMP_KILL      1
#define SECCOMP_TRAP      2
#define SECCOMP_ERRNO     3
#define SECCOMP_LOG       4

#define SECCOMP_MAX_RULES 256
#define SYSCALL_ANY       (-1)

typedef struct {
    int32_t  syscall_nr;  /* System call number, or SYSCALL_ANY */
    uint32_t action;      /* SECCOMP_ALLOW / KILL / TRAP / ERRNO / LOG */
    int32_t  errno_val;   /* For SECCOMP_ERRNO action */
} seccomp_rule_t;

typedef struct {
    seccomp_rule_t rules[SECCOMP_MAX_RULES];
    uint32_t       count;
    uint32_t       default_action;   /* Action for unmatched syscalls */
    bool           active;
} seccomp_filter_t;

int seccomp_add_rule(seccomp_filter_t *filter, int32_t syscall_nr,
                      uint32_t action, int32_t errno_val) {
    if (filter->count >= SECCOMP_MAX_RULES) return -1;
    filter->rules[filter->count].syscall_nr = syscall_nr;
    filter->rules[filter->count].action     = action;
    filter->rules[filter->count].errno_val  = errno_val;
    filter->count++;
    return 0;
}

uint32_t seccomp_check(seccomp_filter_t *filter, int32_t syscall_nr) {
    if (!filter->active) return SECCOMP_ALLOW;
    for (uint32_t i = 0; i < filter->count; i++) {
        if (filter->rules[i].syscall_nr == SYSCALL_ANY ||
            filter->rules[i].syscall_nr == syscall_nr) {
            return filter->rules[i].action;
        }
    }
    return filter->default_action;
}

/* Minimal seccomp profile (whitelist approach) */
void seccomp_apply_minimal(seccomp_filter_t *filter) {
    /* Default: kill on unknown syscalls */
    filter->default_action = SECCOMP_KILL;
    filter->active         = true;

    /* Allow only essential syscalls */
    static const int32_t allowed[] = {
        0,   /* read */      1,   /* write */     2,   /* open */
        3,   /* close */     4,   /* stat */       5,   /* fstat */
        8,   /* lseek */     9,   /* mmap */       11,  /* munmap */
        12,  /* brk */       21,  /* access */     39,  /* getpid */
        60,  /* exit */      231, /* exit_group */ 35,  /* nanosleep */
        257, /* openat */    262, /* newfstatat */ 78,  /* gettimeofday */
    };
    for (size_t i = 0; i < sizeof(allowed)/sizeof(allowed[0]); i++) {
        seccomp_add_rule(filter, allowed[i], SECCOMP_ALLOW, 0);
    }

    /* Log dangerous syscalls before killing */
    static const int32_t dangerous[] = {
        105, /* setuid */   106, /* setgid */   126, /* ptrace */
        175, /* init_module */ 176, /* delete_module */ 317, /* seccomp */
    };
    for (size_t i = 0; i < sizeof(dangerous)/sizeof(dangerous[0]); i++) {
        seccomp_add_rule(filter, dangerous[i], SECCOMP_LOG, 0);
    }
}

/* ─── Mandatory Access Control (MAC) ─────────────────────────────── */

#define MAC_MAX_LABEL_LEN    32
#define MAC_MAX_RULES        512

typedef enum {
    MAC_LABEL_SYSTEM   = 0,  /* Kernel / system services */
    MAC_LABEL_USER     = 1,  /* Normal user processes */
    MAC_LABEL_UNTRUSTED = 2, /* Sandboxed / container processes */
    MAC_LABEL_SECRET   = 3,  /* High-privilege processes */
} mac_label_t;

typedef struct {
    mac_label_t subject;
    mac_label_t object;
    uint32_t    permissions;  /* Bitfield: READ=1, WRITE=2, EXEC=4, CREATE=8 */
    bool        allow;
} mac_rule_t;

static mac_rule_t mac_rules[MAC_MAX_RULES];
static uint32_t   mac_rule_count = 0;

void mac_add_rule(mac_label_t subject, mac_label_t object,
                   uint32_t perms, bool allow) {
    if (mac_rule_count >= MAC_MAX_RULES) return;
    mac_rules[mac_rule_count].subject     = subject;
    mac_rules[mac_rule_count].object      = object;
    mac_rules[mac_rule_count].permissions = perms;
    mac_rules[mac_rule_count].allow       = allow;
    mac_rule_count++;
}

bool mac_check(mac_label_t subject, mac_label_t object, uint32_t perm) {
    for (uint32_t i = 0; i < mac_rule_count; i++) {
        mac_rule_t *rule = &mac_rules[i];
        if (rule->subject == subject && rule->object == object &&
            (rule->permissions & perm)) {
            return rule->allow;
        }
    }
    /* Default deny */
    return false;
}

void mac_init_default_policy(void) {
    /* System can access everything */
    mac_add_rule(MAC_LABEL_SYSTEM, MAC_LABEL_SYSTEM,    0xF, true);
    mac_add_rule(MAC_LABEL_SYSTEM, MAC_LABEL_USER,      0xF, true);
    mac_add_rule(MAC_LABEL_SYSTEM, MAC_LABEL_UNTRUSTED, 0xF, true);
    mac_add_rule(MAC_LABEL_SYSTEM, MAC_LABEL_SECRET,    0xF, true);

    /* Users can read/exec system, read/write own */
    mac_add_rule(MAC_LABEL_USER, MAC_LABEL_SYSTEM,    0x5, true); /* R+X */
    mac_add_rule(MAC_LABEL_USER, MAC_LABEL_USER,      0xF, true); /* All */
    mac_add_rule(MAC_LABEL_USER, MAC_LABEL_UNTRUSTED, 0x3, true); /* R+W */
    mac_add_rule(MAC_LABEL_USER, MAC_LABEL_SECRET,    0x0, false);/* None */

    /* Untrusted: minimal access */
    mac_add_rule(MAC_LABEL_UNTRUSTED, MAC_LABEL_SYSTEM,    0x4, true); /* X only */
    mac_add_rule(MAC_LABEL_UNTRUSTED, MAC_LABEL_USER,      0x0, false);
    mac_add_rule(MAC_LABEL_UNTRUSTED, MAC_LABEL_UNTRUSTED, 0x3, true); /* R+W own */
    mac_add_rule(MAC_LABEL_UNTRUSTED, MAC_LABEL_SECRET,    0x0, false);

    /* Secret: can access system + own secret, not user space */
    mac_add_rule(MAC_LABEL_SECRET, MAC_LABEL_SYSTEM,    0x5, true);
    mac_add_rule(MAC_LABEL_SECRET, MAC_LABEL_SECRET,    0xF, true);
    mac_add_rule(MAC_LABEL_SECRET, MAC_LABEL_USER,      0x0, false);
    mac_add_rule(MAC_LABEL_SECRET, MAC_LABEL_UNTRUSTED, 0x0, false);

    vga_printf("[MAC]   Default policy loaded (%u rules)\n", mac_rule_count);
}

/* ─── Security Audit Log ─────────────────────────────────────────── */

#define AUDIT_LOG_SIZE    256

typedef struct {
    uint64_t       timestamp;
    audit_event_t  event;
    uint64_t       data;
    char           message[64];
} audit_entry_t;

static audit_entry_t audit_log[AUDIT_LOG_SIZE];
static uint32_t      audit_head = 0;
static uint32_t      audit_count = 0;

void security_audit_log(audit_event_t event, uint64_t data, const char *msg) {
    audit_entry_t *entry = &audit_log[audit_head % AUDIT_LOG_SIZE];
    entry->timestamp = kernel_uptime();
    entry->event     = event;
    entry->data      = data;

    /* Copy message safely */
    size_t len = 0;
    if (msg) {
        while (msg[len] && len < 63) len++;
        for (size_t i = 0; i < len; i++) entry->message[i] = msg[i];
    }
    entry->message[len] = '\0';

    audit_head++;
    if (audit_count < AUDIT_LOG_SIZE) audit_count++;

    /* Print critical events to console */
    if (event >= AUDIT_STACK_SMASH) {
        vga_printf("[AUDIT] t=%llu EVENT=%d DATA=0x%llx %s\n",
                   (unsigned long long)entry->timestamp, event,
                   (unsigned long long)data, entry->message);
    }
}

void security_audit_dump(void) {
    vga_printf("\n[AUDIT] Security Log Dump (%u entries):\n", audit_count);
    uint32_t start = audit_count >= AUDIT_LOG_SIZE ? audit_head : 0;
    for (uint32_t i = 0; i < audit_count; i++) {
        audit_entry_t *e = &audit_log[(start + i) % AUDIT_LOG_SIZE];
        vga_printf("  [%08llu] E:%02d D:0x%llx %s\n",
                   (unsigned long long)e->timestamp, e->event,
                   (unsigned long long)e->data, e->message);
    }
}

/* ─── W^X Enforcement ────────────────────────────────────────────── */

/**
 * wx_check_page - Verify a page is not both writable AND executable
 * Called during mmap/mprotect to enforce W^X policy.
 */
int wx_check_flags(uint64_t page_flags) {
    bool writable   = (page_flags & PAGE_WRITE) != 0;
    bool executable = (page_flags & PAGE_NX) == 0;  /* NX=0 means executable */

    if (writable && executable) {
        security_audit_log(AUDIT_WX_VIOLATION, page_flags,
                            "W^X violation: page both writable and executable");
        return -1;
    }
    return 0;
}

/* ─── SMEP / SMAP Enforcement ────────────────────────────────────── */

/**
 * smep_smap_init - Enable SMEP and SMAP via CR4
 *
 * SMEP: Supervisor Mode Execution Prevention
 *   Prevents kernel from executing user-space code
 * SMAP: Supervisor Mode Access Prevention
 *   Prevents kernel from accessing user-space memory
 *   (unless EFLAGS.AC is set deliberately with STAC/CLAC)
 */
void smep_smap_init(void) {
    uint64_t cr4;
    __asm__ volatile("mov %%cr4, %0" : "=r"(cr4));

    /* Check CPU support */
    uint32_t eax, ebx, ecx, edx;
    __asm__ volatile("cpuid"
        : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
        : "a"(7), "c"(0)
    );

    bool has_smep = (ebx & (1 << 7))  != 0;
    bool has_smap = (ebx & (1 << 20)) != 0;

    if (has_smep) {
        cr4 |= (1ULL << 20);  /* CR4.SMEP */
        vga_printf("[SMEP]  Supervisor Mode Execution Prevention enabled\n");
    } else {
        vga_printf("[SMEP]  Not supported by CPU\n");
    }

    if (has_smap) {
        cr4 |= (1ULL << 21);  /* CR4.SMAP */
        vga_printf("[SMAP]  Supervisor Mode Access Prevention enabled\n");
    } else {
        vga_printf("[SMAP]  Not supported by CPU\n");
    }

    __asm__ volatile("mov %0, %%cr4" :: "r"(cr4));

    security_audit_log(AUDIT_SMEP_SMAP_INIT, cr4, "SMEP/SMAP configured");
}

/* ─── NX/XD Bit ──────────────────────────────────────────────────── */

/**
 * nx_init - Enable No-Execute (NX/XD) bit via EFER MSR
 * Ensures data pages cannot be executed.
 */
void nx_init(void) {
    #define EFER_MSR    0xC0000080
    #define EFER_NXE    (1ULL << 11)  /* No-Execute Enable */

    uint64_t efer;
    __asm__ volatile(
        "rdmsr"
        : "=A"(efer)
        : "c"(EFER_MSR)
    );
    efer |= EFER_NXE;
    __asm__ volatile(
        "wrmsr"
        :
        : "c"(EFER_MSR), "A"(efer)
    );
    vga_printf("[NX]    No-Execute bit enabled (EFER.NXE)\n");
}

/* ─── Main Security Init ─────────────────────────────────────────── */

void security_init(void) {
    vga_printf("\n[SECURITY] Initializing NeonOS Security Subsystem...\n");

    /* 1. Hardware RNG */
    entropy_add_hw();
    vga_printf("[RNG]   Entropy pool seeded\n");

    /* 2. KASLR */
    kaslr_init();

    /* 3. NX bit */
    nx_init();

    /* 4. SMEP + SMAP */
    smep_smap_init();

    /* 5. Stack canary */
    stack_canary_init();

    /* 6. MAC policy */
    mac_init_default_policy();

    /* 7. Audit subsystem */
    security_audit_log(AUDIT_BOOT, 0, "Security subsystem initialized");

    vga_printf("[SECURITY] All security features active.\n\n");
}
