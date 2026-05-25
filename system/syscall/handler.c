/*
 * NeonOS System Call Handler
 * ===========================
 * Entry point for all system calls.
 * Saves/restores user context, dispatches to handlers.
 */

#include "syscalls.h"
#include "handler.h"
#include "../../kernel/core/kernel.h"
#include "../../kernel/process/process.h"
#include "../../kernel/memory/vm.h"

/* System call table */
typedef uint64_t (*syscall_fn_t)(uint64_t, uint64_t, uint64_t,
                                  uint64_t, uint64_t, uint64_t);

static syscall_fn_t syscall_table[256] = {
    [SYS_READ]         = (syscall_fn_t)sys_read,
    [SYS_WRITE]        = (syscall_fn_t)sys_write,
    [SYS_OPEN]         = (syscall_fn_t)sys_open,
    [SYS_CLOSE]        = (syscall_fn_t)sys_close,
    [SYS_STAT]         = (syscall_fn_t)sys_stat,
    [SYS_FSTAT]        = (syscall_fn_t)sys_fstat,
    [SYS_LSEEK]        = (syscall_fn_t)sys_lseek,
    [SYS_MMAP]         = (syscall_fn_t)sys_mmap,
    [SYS_MPROTECT]     = (syscall_fn_t)sys_mprotect,
    [SYS_MUNMAP]       = (syscall_fn_t)sys_munmap,
    [SYS_BRK]          = (syscall_fn_t)sys_brk,
    [SYS_FORK]         = (syscall_fn_t)sys_fork,
    [SYS_EXECVE]       = (syscall_fn_t)sys_execve,
    [SYS_EXIT]         = (syscall_fn_t)sys_exit,
    [SYS_WAIT4]        = (syscall_fn_t)sys_wait4,
    [SYS_KILL]         = (syscall_fn_t)sys_kill,
    [SYS_GETPID]       = (syscall_fn_t)sys_getpid,
    [SYS_SOCKET]       = (syscall_fn_t)sys_socket,
    [SYS_BIND]         = (syscall_fn_t)sys_bind,
    [SYS_LISTEN]       = (syscall_fn_t)sys_listen,
    [SYS_ACCEPT]       = (syscall_fn_t)sys_accept,
    [SYS_CONNECT]      = (syscall_fn_t)sys_connect,
    [SYS_SENDTO]       = (syscall_fn_t)sys_sendto,
    [SYS_RECVFROM]     = (syscall_fn_t)sys_recvfrom,
    [SYS_GETCWD]       = (syscall_fn_t)sys_getcwd,
    [SYS_CHDIR]        = (syscall_fn_t)sys_chdir,
    [SYS_MKDIR]        = (syscall_fn_t)sys_mkdir,
    [SYS_UNLINK]       = (syscall_fn_t)sys_unlink,
    [SYS_RENAME]       = (syscall_fn_t)sys_rename,
    [SYS_DUP]          = (syscall_fn_t)sys_dup,
    [SYS_DUP2]         = (syscall_fn_t)sys_dup2,
    [SYS_PIPE]         = (syscall_fn_t)sys_pipe,
    [SYS_GETUID]       = (syscall_fn_t)sys_getuid,
    [SYS_GETGID]       = (syscall_fn_t)sys_getgid,
    [SYS_CHMOD]        = (syscall_fn_t)sys_chmod,
    [SYS_CHOWN]        = (syscall_fn_t)sys_chown,
    [SYS_NANOSLEEP]    = (syscall_fn_t)sys_nanosleep,
    [SYS_UNAME]        = (syscall_fn_t)sys_uname,
    [SYS_REBOOT]       = (syscall_fn_t)sys_reboot,
    [SYS_SCHED_YIELD]  = (syscall_fn_t)sys_sched_yield,
    [SYS_MOUNT]        = (syscall_fn_t)sys_mount,
    [SYS_OPENAT]       = (syscall_fn_t)sys_openat,
    /* NeonOS-specific */
    [200] = (syscall_fn_t)sys_neon_lockdown,
    [201] = (syscall_fn_t)sys_neon_trust_query,
    [202] = (syscall_fn_t)sys_neon_usb_control,
    [203] = (syscall_fn_t)sys_neon_fw_rule,
    [204] = (syscall_fn_t)sys_neon_ids_query,
    [205] = (syscall_fn_t)sys_neon_sandbox_enter,
    [206] = (syscall_fn_t)sys_neon_integrity_check,
    [207] = (syscall_fn_t)sys_neon_capability_set,
};

/*
 * syscall_entry - Called from assembly ISR after saving registers
 * Registers (System V AMD64 ABI):
 *   rax = syscall number
 *   rdi = arg1, rsi = arg2, rdx = arg3
 *   r10 = arg4, r8  = arg5, r9  = arg6
 */
uint64_t syscall_entry(uint64_t num,  uint64_t a1, uint64_t a2,
                        uint64_t a3,  uint64_t a4, uint64_t a5,
                        uint64_t a6) {
    /* Security: validate syscall number */
    if (num >= 256) {
        kprintf("[SYSCALL] Invalid syscall %llu from PID %d\n",
                num, get_current_pid());
        return (uint64_t)-ENOSYS;
    }

    /* Check seccomp filter for current process */
    if (!seccomp_check(num)) {
        kprintf("[SYSCALL] SECCOMP blocked syscall %llu for PID %d\n",
                num, get_current_pid());
        send_signal_to_current(SIGSYS);
        return (uint64_t)-EPERM;
    }

    /* Dispatch */
    syscall_fn_t fn = syscall_table[num];
    if (!fn) {
        kprintf("[SYSCALL] Unimplemented syscall %llu\n", num);
        return (uint64_t)-ENOSYS;
    }

    /* Log for audit if enabled */
    if (audit_enabled()) {
        audit_log_syscall(num, a1, a2, a3, get_current_pid());
    }

    uint64_t ret = fn(a1, a2, a3, a4, a5, a6);
    return ret;
}

/* NeonOS-specific syscalls */
uint64_t sys_neon_lockdown(uint64_t level, uint64_t reason_ptr,
                            uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    (void)a3; (void)a4; (void)a5; (void)a6;
    if (!capable(CAP_SYS_ADMIN)) return (uint64_t)-EPERM;
    const char *reason = (const char *)reason_ptr;
    return (uint64_t)kernel_set_lockdown_level((int)level, reason);
}

uint64_t sys_neon_trust_query(uint64_t pid, uint64_t score_ptr,
                               uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    (void)a3; (void)a4; (void)a5; (void)a6;
    int *score = (int *)score_ptr;
    if (!score) return (uint64_t)-EINVAL;
    process_t *proc = get_process((pid_t)pid);
    if (!proc) return (uint64_t)-ESRCH;
    *score = proc->trust_score;
    return 0;
}

uint64_t sys_neon_integrity_check(uint64_t path_ptr, uint64_t result_ptr,
                                   uint64_t a3, uint64_t a4, uint64_t a5, uint64_t a6) {
    (void)a3; (void)a4; (void)a5; (void)a6;
    const char *path = (const char *)path_ptr;
    integrity_result_t *result = (integrity_result_t *)result_ptr;
    if (!path || !result) return (uint64_t)-EINVAL;
    return (uint64_t)check_file_integrity(path, result);
}
