/*
 * NeonOS System Call Table
 * 256 system calls - Linux ABI compatible
 */

#include "syscalls.h"
#include "../fs/vfs.h"
#include "../../kernel/process/process.h"
#include "../../kernel/memory/heap.h"

/* System call numbers */
#define SYS_READ         0
#define SYS_WRITE        1
#define SYS_OPEN         2
#define SYS_CLOSE        3
#define SYS_STAT         4
#define SYS_FSTAT        5
#define SYS_LSTAT        6
#define SYS_POLL         7
#define SYS_LSEEK        8
#define SYS_MMAP         9
#define SYS_MPROTECT    10
#define SYS_MUNMAP      11
#define SYS_BRK         12
#define SYS_RT_SIGACTION 13
#define SYS_RT_SIGPROCMASK 14
#define SYS_IOCTL       16
#define SYS_PREAD64     17
#define SYS_PWRITE64    18
#define SYS_READV       19
#define SYS_WRITEV      20
#define SYS_PIPE        22
#define SYS_SELECT      23
#define SYS_SCHED_YIELD 24
#define SYS_MREMAP      25
#define SYS_MADVISE     28
#define SYS_DUP         32
#define SYS_DUP2        33
#define SYS_NANOSLEEP   35
#define SYS_GETITIMER   36
#define SYS_ALARM       37
#define SYS_SETITIMER   38
#define SYS_GETPID      39
#define SYS_SOCKET      41
#define SYS_CONNECT     42
#define SYS_ACCEPT      43
#define SYS_SENDTO      44
#define SYS_RECVFROM    45
#define SYS_SENDMSG     46
#define SYS_RECVMSG     47
#define SYS_SHUTDOWN    48
#define SYS_BIND        49
#define SYS_LISTEN      50
#define SYS_GETSOCKNAME 51
#define SYS_GETPEERNAME 52
#define SYS_FORK        57
#define SYS_VFORK       58
#define SYS_EXECVE      59
#define SYS_EXIT        60
#define SYS_WAIT4       61
#define SYS_KILL        62
#define SYS_UNAME       63
#define SYS_FCNTL       72
#define SYS_GETCWD      79
#define SYS_CHDIR       80
#define SYS_MKDIR       83
#define SYS_RMDIR       84
#define SYS_UNLINK      87
#define SYS_RENAME      82
#define SYS_CHMOD       90
#define SYS_CHOWN       92
#define SYS_GETUID      102
#define SYS_GETGID      104
#define SYS_SETUID      105
#define SYS_SETGID      106
#define SYS_GETEUID     107
#define SYS_GETEGID     108
#define SYS_GETPPID     110
#define SYS_SETSID      112
#define SYS_GETPGRP     111
#define SYS_MOUNT       165
#define SYS_UMOUNT2     166
#define SYS_REBOOT      169
#define SYS_GETDENTS64  217
#define SYS_GETDENTS    78
#define SYS_OPENAT      257
#define SYS_MKDIRAT     258
#define SYS_SYMLINKAT   266
#define SYS_DUP3        292
#define SYS_PIPE2       293

/* System call handler */
uint64_t syscall_dispatch(uint64_t num, uint64_t a1, uint64_t a2,
                           uint64_t a3, uint64_t a4, uint64_t a5,
                           uint64_t a6) {
    switch (num) {
        case SYS_READ:    return sys_read(a1, (void*)a2, a3);
        case SYS_WRITE:   return sys_write(a1, (void*)a2, a3);
        case SYS_OPEN:    return sys_open((char*)a1, a2, a3);
        case SYS_CLOSE:   return sys_close(a1);
        case SYS_STAT:    return sys_stat((char*)a1, (stat_t*)a2);
        case SYS_FSTAT:   return sys_fstat(a1, (stat_t*)a2);
        case SYS_LSEEK:   return sys_lseek(a1, a2, a3);
        case SYS_MMAP:    return sys_mmap(a1,a2,a3,a4,a5,a6);
        case SYS_MUNMAP:  return sys_munmap(a1, a2);
        case SYS_BRK:     return sys_brk(a1);
        case SYS_FORK:    return sys_fork();
        case SYS_EXECVE:  return sys_execve((char*)a1,(char**)a2,(char**)a3);
        case SYS_EXIT:    sys_exit(a1); return 0;
        case SYS_WAIT4:   return sys_wait4(a1,(int*)a2,a3,(void*)a4);
        case SYS_KILL:    return sys_kill(a1, a2);
        case SYS_GETPID:  return get_current_pid();
        case SYS_GETPPID: return get_current_ppid();
        case SYS_GETCWD:  return sys_getcwd((char*)a1, a2);
        case SYS_CHDIR:   return sys_chdir((char*)a1);
        case SYS_MKDIR:   return sys_mkdir((char*)a1, a2);
        case SYS_UNLINK:  return sys_unlink((char*)a1);
        case SYS_RENAME:  return sys_rename((char*)a1,(char*)a2);
        case SYS_SOCKET:  return sys_socket(a1,a2,a3);
        case SYS_BIND:    return sys_bind(a1,(void*)a2,a3);
        case SYS_LISTEN:  return sys_listen(a1,a2);
        case SYS_ACCEPT:  return sys_accept(a1,(void*)a2,(uint32_t*)a3);
        case SYS_CONNECT: return sys_connect(a1,(void*)a2,a3);
        case SYS_SENDTO:  return sys_sendto(a1,(void*)a2,a3,a4,(void*)a5,a6);
        case SYS_RECVFROM:return sys_recvfrom(a1,(void*)a2,a3,a4,(void*)a5,(uint32_t*)a6);
        case SYS_NANOSLEEP: return sys_nanosleep((void*)a1,(void*)a2);
        case SYS_GETUID:  return get_current_uid();
        case SYS_GETGID:  return get_current_gid();
        case SYS_UNAME:   return sys_uname((void*)a1);
        case SYS_REBOOT:  return sys_reboot(a1,a2,a3,(void*)a4);
        case SYS_MOUNT:   return sys_mount((char*)a1,(char*)a2,(char*)a3,a4,(void*)a5);
        case SYS_DUP:     return sys_dup(a1);
        case SYS_DUP2:    return sys_dup2(a1,a2);
        case SYS_PIPE:    return sys_pipe((int*)a1);
        case SYS_SCHED_YIELD: sched_yield(); return 0;
        case SYS_CHMOD:   return sys_chmod((char*)a1,a2);
        case SYS_CHOWN:   return sys_chown((char*)a1,a2,a3);

        default:
            return -ENOSYS;
    }
}

/* sys_uname - Return system info */
int sys_uname(struct utsname *buf) {
    if (!buf) return -EFAULT;
    strncpy(buf->sysname,  "NeonOS",  65);
    strncpy(buf->nodename, "neonos",  65);
    strncpy(buf->release,  "1.0.0",   65);
    strncpy(buf->version,  "#1 SMP NeonOS 1.0.0-Phantom", 65);
    strncpy(buf->machine,  "x86_64",  65);
    strncpy(buf->domainname, "neon.local", 65);
    return 0;
}

/* sys_reboot */
int sys_reboot(int magic1, int magic2, int cmd, void *arg) {
    if (magic1 != 0xfee1dead) return -EINVAL;
    switch (cmd) {
        case 0x01234567: /* RESTART */
            kernel_reboot();
            break;
        case 0x4321fedc: /* HALT */
            kernel_halt();
            break;
        case 0x28121969: /* POWER OFF */
            kernel_poweroff();
            break;
    }
    return 0;
}
