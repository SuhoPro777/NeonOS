/*
 * NeonOS Kernel — scheduler_advanced.h
 * Advanced Process Scheduler — Public Interface
 */

#ifndef SCHEDULER_ADVANCED_H
#define SCHEDULER_ADVANCED_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "../core/kernel.h"

/* ─── Scheduling policies ────────────────────────────────────────── */
typedef enum {
    SCHED_NORMAL   = 0,
    SCHED_FIFO     = 1,
    SCHED_RR       = 2,
    SCHED_BATCH    = 3,
    SCHED_IDLE     = 5,
    SCHED_DEADLINE = 6,
} sched_policy_t;

/* ─── Process states ─────────────────────────────────────────────── */
typedef enum {
    PROC_RUNNING  = 0,
    PROC_RUNNABLE = 1,
    PROC_SLEEPING = 2,
    PROC_WAITING  = 3,
    PROC_STOPPED  = 4,
    PROC_ZOMBIE   = 5,
    PROC_DEAD     = 6,
} proc_state_t;

/* ─── CPU context ────────────────────────────────────────────────── */
typedef struct {
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;
    uint64_t rip;
    uint64_t rflags;
    uint64_t cr3;
    uint16_t cs, ds, es, ss, fs, gs;
    void    *fpu_state;
} __attribute__((packed)) cpu_context_t;

/* ─── Scheduling statistics ──────────────────────────────────────── */
typedef struct {
    uint64_t run_time_ns;
    uint64_t wait_time_ns;
    uint64_t ctx_switches;
    uint64_t voluntary_switches;
    uint64_t involuntary_switches;
    uint64_t page_faults;
    uint64_t last_run_tick;
    uint64_t ticks_starved;
} sched_stats_t;

/* ─── Process Control Block ──────────────────────────────────────── */
typedef struct process {
    pid_t          pid;
    pid_t          ppid;
    pid_t          tgid;
    uid_t          uid, euid;
    gid_t          gid, egid;
    char           name[64];

    sched_policy_t policy;
    int32_t        priority;
    int32_t        nice;
    uint32_t       time_slice;
    uint32_t       time_left;
    uint64_t       vruntime;
    uint64_t       deadline;
    uint64_t       period;
    uint64_t       runtime;
    uint64_t       cpu_affinity;

    proc_state_t   state;
    int            exit_code;
    uint64_t       flags;

    uint64_t       cr3;
    uint64_t       stack_base;
    size_t         stack_size;
    uint64_t       brk;

    uint64_t       capabilities;
    uint64_t       mac_label;
    uint64_t       seccomp_ptr;

    cpu_context_t  ctx;
    sched_stats_t  stats;

    struct process *next;
    struct process *prev;
    struct process *children;
    struct process *sibling;

    uint64_t       wait_event;
} process_t;

/* ─── Public API ─────────────────────────────────────────────────── */
void       scheduler_init(uint32_t cpu_count);
void       scheduler_tick(uint32_t cpu_id);
void       scheduler_print_stats(uint32_t cpu_id);
void       sched_enqueue(process_t *proc, uint32_t cpu_id);
void       sched_dequeue(process_t *proc, uint32_t cpu_id);
process_t *scheduler_pick_next(uint32_t cpu_id);
void       context_switch(process_t *prev, process_t *next);

#endif /* SCHEDULER_ADVANCED_H */
