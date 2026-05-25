/* neon_syscalls.h – NeonOS custom syscall range 400-499 */
#ifndef NEON_SYSCALLS_H
#define NEON_SYSCALLS_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "../../kernel/process/process.h"

/* ── Syscall numbers ── */
#define SYS_NEON_INFO        400
#define SYS_NEON_SANDBOX     401
#define SYS_NEON_CRYPTO      402
#define SYS_NEON_PERF        403
#define SYS_NEON_CAPABILITY  404
#define SYS_NEON_SEAL        405
#define SYS_NEON_LOG         406

/* ── Capabilities ── */
#define CAP_NET_RAW    (1 << 0)
#define CAP_SYS_PTRACE (1 << 1)
#define CAP_SYS_ADMIN  (1 << 2)
#define CAP_SYS_MODULE (1 << 3)
#define CAP_AUDIT      (1 << 4)
#define CAP_PERF       (1 << 5)
#define CAP_NET_ADMIN  (1 << 6)

/* ── Namespace flags ── */
#define NS_PID  (1 << 0)
#define NS_NET  (1 << 1)
#define NS_MNT  (1 << 2)
#define NS_USER (1 << 3)

/* ── Audit events ── */
#define AUDIT_SANDBOX_CHANGE 0x01
#define AUDIT_CAP_DROP       0x02
#define AUDIT_MEM_SEAL       0x03

/* ── Crypto request struct (user-facing) ── */
typedef struct neon_crypto_req neon_crypto_req_t;
typedef struct neon_perf_counter neon_perf_counter_t;

/* ── Dispatch ── */
long neon_syscall_dispatch(uint64_t num,
                            uint64_t a1, uint64_t a2,
                            uint64_t a3, uint64_t a4);

/* Individual handlers */
long sys_neon_info(int query_type, void *out_buf, size_t buf_size);
long sys_neon_sandbox(int op, uint8_t level);
long sys_neon_crypto(int algo, neon_crypto_req_t *req);
long sys_neon_perf(int op, uint32_t event_id, neon_perf_counter_t *out);
long sys_neon_capability(int op, uint32_t cap_mask, pid_t pid);
long sys_neon_seal(const void *addr, size_t len);
long sys_neon_log(uint8_t severity, const char *msg, size_t msg_len);

#endif /* NEON_SYSCALLS_H */
