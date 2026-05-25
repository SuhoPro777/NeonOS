/*
 * NeonOS Kernel Security Subsystem — security.h
 */

#ifndef KERNEL_SECURITY_H
#define KERNEL_SECURITY_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ─── Audit Event Types ──────────────────────────────────────── */
typedef enum {
    AUDIT_BOOT           = 0,
    AUDIT_SYSCALL_DENY   = 1,
    AUDIT_MAC_DENY       = 2,
    AUDIT_CAP_DENY       = 3,
    AUDIT_WX_VIOLATION   = 4,
    AUDIT_SMEP_SMAP_INIT = 5,
    AUDIT_STACK_SMASH    = 10,  /* >= 10: critical */
    AUDIT_SHADOW_CORRUPT = 11,
    AUDIT_SHADOW_OVERFLOW= 12,
    AUDIT_SHADOW_UNDERFLOW=13,
    AUDIT_RET_HIJACK     = 14,
    AUDIT_HEAP_OVERFLOW  = 15,
    AUDIT_UAF            = 16,
    AUDIT_DOUBLE_FREE    = 17,
} audit_event_t;

/* ─── MAC Labels ─────────────────────────────────────────────── */
typedef enum {
    MAC_LABEL_SYSTEM    = 0,
    MAC_LABEL_USER      = 1,
    MAC_LABEL_UNTRUSTED = 2,
    MAC_LABEL_SECRET    = 3,
} mac_label_t;

/* MAC permissions */
#define MAC_READ    0x1
#define MAC_WRITE   0x2
#define MAC_EXEC    0x4
#define MAC_CREATE  0x8

/* ─── Capability Set ─────────────────────────────────────────── */
typedef struct {
    uint64_t effective;
    uint64_t permitted;
    uint64_t inheritable;
    uint64_t ambient;
    uint64_t bounding;
} cap_set_t;

/* Capability bits */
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
#define CAP_MAX           64

/* ─── Seccomp ────────────────────────────────────────────────── */
#define SECCOMP_ALLOW  0
#define SECCOMP_KILL   1
#define SECCOMP_TRAP   2
#define SECCOMP_ERRNO  3
#define SECCOMP_LOG    4
#define SECCOMP_MAX_RULES 256
#define SYSCALL_ANY   (-1)

typedef struct {
    int32_t  syscall_nr;
    uint32_t action;
    int32_t  errno_val;
} seccomp_rule_t;

typedef struct {
    seccomp_rule_t rules[SECCOMP_MAX_RULES];
    uint32_t       count;
    uint32_t       default_action;
    bool           active;
} seccomp_filter_t;

/* ─── Page Flags (W^X) ───────────────────────────────────────── */
#define PAGE_PRESENT  (1ULL << 0)
#define PAGE_WRITE    (1ULL << 1)
#define PAGE_USER     (1ULL << 2)
#define PAGE_NX       (1ULL << 63)

/* ─── Function Declarations ──────────────────────────────────── */

/* Initialization */
void security_init(void);

/* KASLR */
void     kaslr_init(void);
uint64_t kaslr_get_offset(void);

/* RNG */
void     entropy_add_hw(void);
uint64_t secure_random64(void);
uint32_t secure_random32(void);
void     secure_random_bytes(void *buf, size_t n);

/* Stack protection */
void stack_canary_init(void);
void __stack_chk_fail(void) __attribute__((noreturn));

/* Shadow stack */
void     shadow_stack_push(uint64_t return_addr);
uint64_t shadow_stack_pop(uint64_t expected_addr);

/* Capabilities */
bool cap_has(const cap_set_t *caps, int capability);
bool cap_permitted(const cap_set_t *caps, int capability);
int  cap_raise(cap_set_t *caps, int capability);
int  cap_drop(cap_set_t *caps, int capability);
void cap_drop_all(cap_set_t *caps);

/* Seccomp */
int      seccomp_add_rule(seccomp_filter_t *f, int32_t syscall_nr, uint32_t action, int32_t errno_val);
uint32_t seccomp_check(seccomp_filter_t *f, int32_t syscall_nr);
void     seccomp_apply_minimal(seccomp_filter_t *f);

/* MAC */
void mac_add_rule(mac_label_t subject, mac_label_t object, uint32_t perms, bool allow);
bool mac_check(mac_label_t subject, mac_label_t object, uint32_t perm);
void mac_init_default_policy(void);

/* W^X */
int  wx_check_flags(uint64_t page_flags);

/* SMEP/SMAP/NX */
void smep_smap_init(void);
void nx_init(void);

/* Audit */
void security_audit_log(audit_event_t event, uint64_t data, const char *msg);
void security_audit_dump(void);

#endif /* KERNEL_SECURITY_H */
