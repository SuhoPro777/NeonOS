/*
 * NeonOS Kernel — scheduler_advanced.c
 * Advanced Process Scheduler
 *
 * Scheduling policies:
 *   - SCHED_NORMAL    : Completely Fair Scheduler (CFS-inspired)
 *   - SCHED_FIFO      : First-In-First-Out real-time
 *   - SCHED_RR        : Round-Robin real-time
 *   - SCHED_IDLE      : Lowest priority background
 *   - SCHED_BATCH     : CPU-intensive batch jobs
 *
 * Features:
 *   - Multilevel feedback queue (MLFQ)
 *   - Priority aging (prevents starvation)
 *   - CPU affinity masks
 *   - Load balancing across SMP cores
 *   - Per-CPU run queues
 *   - Real-time deadline scheduling (EDF-inspired)
 *   - Process groups & sessions
 *   - Preemption with voluntary yield points
 */

#include "scheduler_advanced.h"
#include "../core/kernel.h"
#include "../core/security.h"
#include "../memory/secure_heap.h"

/* ─── Constants ─────────────────────────────────────────────────── */

#define MAX_CPUS          8
#define MAX_PROCESSES     4096
#define MAX_PRIORITY      139    /* 0=highest RT, 100-139=normal */
#define MIN_PRIORITY      0
#define NICE_MIN          (-20)
#define NICE_MAX          19
#define SCHED_NORMAL_PRI  120    /* base priority for normal processes */
#define RT_PRIORITY_BASE  0      /* real-time priorities 0..99 */
#define TIME_SLICE_BASE   10     /* 10ms base quantum */
#define TIME_SLICE_MIN    1      /* 1ms minimum */
#define TIME_SLICE_MAX    200    /* 200ms maximum */
#define SCHED_TICK_HZ     1000  /* 1kHz scheduler tick */
#define STARVATION_TICKS  5000  /* boost priority after 5s starvation */

/* ─── Scheduling policies ────────────────────────────────────────── */

typedef enum {
    SCHED_NORMAL = 0,
    SCHED_FIFO   = 1,
    SCHED_RR     = 2,
    SCHED_BATCH  = 3,
    SCHED_IDLE   = 5,
    SCHED_DEADLINE = 6,
} sched_policy_t;

/* ─── Process states ─────────────────────────────────────────────── */

typedef enum {
    PROC_RUNNING   = 0,  /* Currently executing on CPU */
    PROC_RUNNABLE  = 1,  /* Ready to run */
    PROC_SLEEPING  = 2,  /* Waiting for event (interruptible) */
    PROC_WAITING   = 3,  /* Uninterruptible wait */
    PROC_STOPPED   = 4,  /* Stopped by signal (SIGSTOP) */
    PROC_ZOMBIE    = 5,  /* Exited, waiting for parent wait() */
    PROC_DEAD      = 6,  /* Fully reaped */
} proc_state_t;

/* ─── CPU context (register state) ──────────────────────────────── */

typedef struct {
    /* General registers */
    uint64_t rax, rbx, rcx, rdx;
    uint64_t rsi, rdi, rbp, rsp;
    uint64_t r8,  r9,  r10, r11;
    uint64_t r12, r13, r14, r15;
    /* Control */
    uint64_t rip;         /* Instruction pointer */
    uint64_t rflags;      /* RFLAGS */
    uint64_t cr3;         /* Page table root */
    /* Segments */
    uint16_t cs, ds, es, ss, fs, gs;
    /* FPU/SSE state pointer */
    void    *fpu_state;
} __attribute__((packed)) cpu_context_t;

/* ─── Scheduling statistics ──────────────────────────────────────── */

typedef struct {
    uint64_t run_time_ns;    /* Total CPU time consumed */
    uint64_t wait_time_ns;   /* Total time waiting */
    uint64_t ctx_switches;   /* Context switch count */
    uint64_t voluntary_switches;
    uint64_t involuntary_switches;
    uint64_t page_faults;
    uint64_t last_run_tick;
    uint64_t ticks_starved;  /* Ticks since last run */
} sched_stats_t;

/* ─── Process Control Block (PCB) ───────────────────────────────── */

typedef struct process {
    /* Identity */
    pid_t          pid;
    pid_t          ppid;       /* Parent PID */
    pid_t          tgid;       /* Thread group ID (for threads) */
    uid_t          uid, euid;  /* Real and effective UID */
    gid_t          gid, egid;
    char           name[64];

    /* Scheduling */
    sched_policy_t policy;
    int32_t        priority;   /* 0..139: 0=highest RT, 120=normal default */
    int32_t        nice;       /* -20..19 */
    uint32_t       time_slice; /* Current time quantum (ticks) */
    uint32_t       time_left;  /* Remaining ticks in current slice */
    uint64_t       vruntime;   /* Virtual runtime for CFS */
    uint64_t       deadline;   /* For SCHED_DEADLINE: absolute deadline */
    uint64_t       period;     /* For SCHED_DEADLINE: period in ns */
    uint64_t       runtime;    /* For SCHED_DEADLINE: max runtime per period */
    uint64_t       cpu_affinity; /* CPU affinity bitmask */

    /* State */
    proc_state_t   state;
    int            exit_code;
    uint64_t       flags;

    /* Memory */
    uint64_t       cr3;        /* Page directory physical address */
    uint64_t       stack_base;
    size_t         stack_size;
    uint64_t       brk;        /* Heap break */

    /* Security */
    cap_set_t      capabilities;
    mac_label_t    mac_label;
    uint64_t       seccomp_ptr; /* Pointer to seccomp filter */

    /* CPU state */
    cpu_context_t  ctx;

    /* Statistics */
    sched_stats_t  stats;

    /* Links */
    struct process *next;
    struct process *prev;
    struct process *children;  /* Linked list of children */
    struct process *sibling;

    /* Wait queue */
    uint64_t       wait_event; /* Event ID being waited on */
} process_t;

/* ─── Per-CPU run queue ──────────────────────────────────────────── */

typedef struct {
    /* Multilevel queue: one list per priority level */
    process_t *queues[MAX_PRIORITY + 1];
    uint32_t   queue_sizes[MAX_PRIORITY + 1];
    uint64_t   total_tasks;
    uint64_t   load;            /* Weighted load sum */
    uint64_t   tick_count;
    process_t *current;         /* Currently running process */
    process_t *idle_task;       /* CPU idle process */
    uint64_t   idle_time;       /* Total idle ticks */

    /* CFS: min virtual runtime on this CPU */
    uint64_t   min_vruntime;
} runqueue_t;

/* ─── Global scheduler state ─────────────────────────────────────── */

static runqueue_t  runqueues[MAX_CPUS];
static uint32_t    num_cpus     = 1;
static uint64_t    sched_ticks  = 0;
static process_t  *process_table[MAX_PROCESSES];
static uint32_t    next_pid     = 1;

/* ─── Time slice calculation ─────────────────────────────────────── */

static uint32_t calc_time_slice(process_t *proc) {
    /* FIFO: infinite quantum */
    if (proc->policy == SCHED_FIFO) return UINT32_MAX;

    /* IDLE: minimal quantum */
    if (proc->policy == SCHED_IDLE) return TIME_SLICE_MIN;

    /* Normal/Batch: based on nice value */
    /*  nice -20 → 200ms, nice 0 → 10ms, nice +19 → 1ms */
    int nice_offset = proc->nice - NICE_MIN;  /* 0..39 */
    uint32_t slice = TIME_SLICE_MAX -
        (uint32_t)((TIME_SLICE_MAX - TIME_SLICE_MIN) * nice_offset / 39);
    return slice > TIME_SLICE_MIN ? slice : TIME_SLICE_MIN;
}

/* ─── CFS virtual runtime ────────────────────────────────────────── */

static void update_vruntime(process_t *proc, uint64_t delta_ns) {
    /* Weight based on nice value (approximate Linux CFS weights) */
    static const uint32_t nice_to_weight[40] = {
        88761, 71755, 56483, 46273, 36291, 29154, 23254, 18705,
        14949, 11916, 9548,  7620,  6100,  4904,  3906,  3121,
        2501,  1991,  1586,  1277,  1024,  820,   655,   526,
        423,   335,   272,   215,   172,   137,   110,   87,
        70,    56,    45,    36,    29,    23,    18,    15,
    };
    uint32_t weight = nice_to_weight[proc->nice - NICE_MIN];
    proc->vruntime += (delta_ns * 1024) / weight;
}

/* ─── Pick next process (CFS pick) ──────────────────────────────── */

static process_t *pick_next_cfs(runqueue_t *rq) {
    process_t *best = NULL;
    uint64_t   min_vrt = UINT64_MAX;

    /* Scan normal priority queues (100–139) */
    for (int p = 100; p <= MAX_PRIORITY; p++) {
        process_t *proc = rq->queues[p];
        while (proc) {
            if (proc->state == PROC_RUNNABLE && proc->vruntime < min_vrt) {
                min_vrt = proc->vruntime;
                best    = proc;
            }
            proc = proc->next;
        }
    }
    return best;
}

static process_t *pick_next_rt(runqueue_t *rq) {
    /* RT: highest priority (lowest number) runnable task */
    for (int p = 0; p < 100; p++) {
        process_t *proc = rq->queues[p];
        if (proc && proc->state == PROC_RUNNABLE) return proc;
    }
    return NULL;
}

static process_t *pick_next_deadline(runqueue_t *rq) {
    /* EDF: earliest absolute deadline */
    process_t *best = NULL;
    uint64_t   min_deadline = UINT64_MAX;
    for (int p = 0; p <= MAX_PRIORITY; p++) {
        process_t *proc = rq->queues[p];
        while (proc) {
            if (proc->policy == SCHED_DEADLINE &&
                proc->state == PROC_RUNNABLE &&
                proc->deadline < min_deadline) {
                min_deadline = proc->deadline;
                best         = proc;
            }
            proc = proc->next;
        }
    }
    return best;
}

/**
 * scheduler_pick_next - Select next process to run
 * Priority order: DEADLINE > RT(FIFO/RR) > CFS(NORMAL/BATCH) > IDLE
 */
process_t *scheduler_pick_next(uint32_t cpu_id) {
    if (cpu_id >= num_cpus) return NULL;
    runqueue_t *rq = &runqueues[cpu_id];

    /* 1. Deadline tasks (EDF) */
    process_t *next = pick_next_deadline(rq);
    if (next) return next;

    /* 2. Real-time tasks */
    next = pick_next_rt(rq);
    if (next) return next;

    /* 3. CFS normal tasks */
    next = pick_next_cfs(rq);
    if (next) return next;

    /* 4. Idle */
    return rq->idle_task;
}

/* ─── Enqueue / Dequeue ──────────────────────────────────────────── */

void sched_enqueue(process_t *proc, uint32_t cpu_id) {
    if (!proc || cpu_id >= num_cpus) return;
    runqueue_t *rq = &runqueues[cpu_id];

    int p = proc->priority;
    proc->next = rq->queues[p];
    proc->prev = NULL;
    if (rq->queues[p]) rq->queues[p]->prev = proc;
    rq->queues[p] = proc;
    rq->queue_sizes[p]++;
    rq->total_tasks++;
    rq->load += (uint64_t)(MAX_PRIORITY - p + 1);  /* simple load metric */
}

void sched_dequeue(process_t *proc, uint32_t cpu_id) {
    if (!proc || cpu_id >= num_cpus) return;
    runqueue_t *rq = &runqueues[cpu_id];

    int p = proc->priority;
    if (proc->prev) proc->prev->next = proc->next;
    else rq->queues[p] = proc->next;
    if (proc->next) proc->next->prev = proc->prev;
    proc->prev = proc->next = NULL;
    if (rq->queue_sizes[p] > 0) rq->queue_sizes[p]--;
    if (rq->total_tasks > 0) rq->total_tasks--;
}

/* ─── Priority aging (starvation prevention) ─────────────────────── */

static void priority_aging(runqueue_t *rq) {
    for (int p = 101; p <= MAX_PRIORITY; p++) {
        process_t *proc = rq->queues[p];
        while (proc) {
            if (proc->state == PROC_RUNNABLE) {
                proc->stats.ticks_starved++;
                if (proc->stats.ticks_starved >= STARVATION_TICKS) {
                    /* Temporarily boost priority by 1 level */
                    if (proc->priority > 100) {
                        proc->priority--;
                        proc->stats.ticks_starved = 0;
                    }
                }
            }
            proc = proc->next;
        }
    }
}

/* ─── Context switch ─────────────────────────────────────────────── */

void context_switch(process_t *prev, process_t *next) {
    if (!next) return;

    /* Save previous process state */
    if (prev && prev->state == PROC_RUNNING) {
        prev->state = PROC_RUNNABLE;
        prev->stats.involuntary_switches++;
    }

    /* Switch page tables */
    if (!prev || prev->cr3 != next->cr3) {
        __asm__ volatile("mov %0, %%cr3" :: "r"(next->cr3) : "memory");
    }

    /* Update statistics */
    if (prev) {
        prev->stats.ctx_switches++;
    }
    next->state = PROC_RUNNING;
    next->stats.ctx_switches++;
    next->time_left = calc_time_slice(next);

    /* Audit RT context switches */
    if (next->policy == SCHED_FIFO || next->policy == SCHED_RR) {
        security_audit_log(AUDIT_SYSCALL_DENY, next->pid, "RT context switch");
    }

    /* Low-level register restore: in real kernel this is assembly */
    /* __asm__ volatile(...) — platform specific */
}

/* ─── Scheduler tick handler ─────────────────────────────────────── */

void scheduler_tick(uint32_t cpu_id) {
    if (cpu_id >= num_cpus) return;
    runqueue_t *rq = &runqueues[cpu_id];
    sched_ticks++;
    rq->tick_count++;

    process_t *cur = rq->current;
    if (!cur) return;

    /* Accounting */
    cur->stats.run_time_ns += (1000000000 / SCHED_TICK_HZ);

    /* CFS: update virtual runtime */
    if (cur->policy == SCHED_NORMAL || cur->policy == SCHED_BATCH) {
        update_vruntime(cur, 1000000000 / SCHED_TICK_HZ);
    }

    /* Decrement time slice */
    if (cur->time_left > 0) cur->time_left--;

    /* RR: if expired, go to back of queue */
    if (cur->policy == SCHED_RR && cur->time_left == 0) {
        sched_dequeue(cur, cpu_id);
        sched_enqueue(cur, cpu_id);
        cur->time_left = calc_time_slice(cur);
    }

    /* Priority aging every 50 ticks */
    if (rq->tick_count % 50 == 0) {
        priority_aging(rq);
    }

    /* Pick next if current expired or higher priority available */
    process_t *next = scheduler_pick_next(cpu_id);
    if (next != cur) {
        rq->current = next;
        context_switch(cur, next);
    }
}

/* ─── SMP Load Balancing ─────────────────────────────────────────── */

static void load_balance(void) {
    if (num_cpus <= 1) return;

    /* Find most and least loaded CPUs */
    uint32_t max_cpu = 0, min_cpu = 0;
    uint64_t max_load = 0, min_load = UINT64_MAX;

    for (uint32_t i = 0; i < num_cpus; i++) {
        if (runqueues[i].load > max_load) {
            max_load = runqueues[i].load;
            max_cpu  = i;
        }
        if (runqueues[i].load < min_load) {
            min_load = runqueues[i].load;
            min_cpu  = i;
        }
    }

    if (max_cpu == min_cpu) return;
    if (max_load - min_load < 2) return;  /* Not worth balancing */

    /* Migrate one task from busiest to idlest CPU */
    runqueue_t *busy = &runqueues[max_cpu];
    for (int p = MAX_PRIORITY; p >= 0; p--) {
        process_t *proc = busy->queues[p];
        while (proc) {
            /* Can we move this process? Check affinity */
            if (proc->cpu_affinity & (1ULL << min_cpu)) {
                process_t *next_proc = proc->next;
                if (proc->state == PROC_RUNNABLE && proc != busy->current) {
                    sched_dequeue(proc, max_cpu);
                    sched_enqueue(proc, min_cpu);
                    return;  /* Migrated one task */
                }
                proc = next_proc;
            } else {
                proc = proc->next;
            }
        }
    }
}

/* ─── Process creation ───────────────────────────────────────────── */

process_t *process_create(const char *name, sched_policy_t policy,
                           int32_t priority, void (*entry)(void)) {
    process_t *proc = (process_t *)kcalloc(1, sizeof(process_t));
    if (!proc) return NULL;

    proc->pid    = next_pid++;
    proc->ppid   = 0;
    proc->tgid   = proc->pid;
    proc->uid    = proc->euid = 1000;  /* Default: unprivileged */
    proc->gid    = proc->egid = 1000;

    /* Copy name safely */
    size_t nlen = 0;
    if (name) { while (name[nlen] && nlen < 63) nlen++; }
    for (size_t i = 0; i < nlen; i++) proc->name[i] = name[i];
    proc->name[nlen] = '\0';

    proc->policy     = policy;
    proc->priority   = (priority >= 0 && priority <= MAX_PRIORITY) ?
                        priority : SCHED_NORMAL_PRI;
    proc->nice       = 0;
    proc->time_slice = calc_time_slice(proc);
    proc->time_left  = proc->time_slice;
    proc->vruntime   = 0;
    proc->cpu_affinity = (1ULL << num_cpus) - 1;  /* All CPUs */
    proc->state      = PROC_RUNNABLE;

    /* Security defaults: no capabilities */
    proc->capabilities.effective = proc->capabilities.permitted = 0;
    proc->capabilities.bounding  = 0;
    proc->mac_label   = MAC_LABEL_USER;

    /* Set instruction pointer */
    proc->ctx.rip = (uint64_t)entry;

    /* Register in process table */
    if (proc->pid < MAX_PROCESSES) {
        process_table[proc->pid] = proc;
    }

    return proc;
}

/* ─── Scheduler init ─────────────────────────────────────────────── */

void scheduler_init(uint32_t cpu_count) {
    num_cpus = (cpu_count > MAX_CPUS) ? MAX_CPUS : cpu_count;

    for (uint32_t i = 0; i < num_cpus; i++) {
        runqueue_t *rq = &runqueues[i];
        for (int p = 0; p <= MAX_PRIORITY; p++) {
            rq->queues[p]       = NULL;
            rq->queue_sizes[p]  = 0;
        }
        rq->total_tasks = 0;
        rq->load        = 0;
        rq->tick_count  = 0;
        rq->current     = NULL;
        rq->min_vruntime = 0;
        rq->idle_time   = 0;

        /* Create idle task for this CPU */
        char idle_name[16] = "idle/0";
        idle_name[5] = '0' + (char)i;
        rq->idle_task = process_create(idle_name, SCHED_IDLE, MAX_PRIORITY, NULL);
        if (rq->idle_task) {
            rq->idle_task->uid = rq->idle_task->euid = 0;
        }
    }

    vga_printf("[SCHED] Scheduler initialized: %u CPU(s), CFS+RT+EDF+MLFQ\n", num_cpus);
    vga_printf("[SCHED] Policies: NORMAL(CFS) / FIFO / RR / BATCH / IDLE / DEADLINE\n");
}

/* ─── Stats ──────────────────────────────────────────────────────── */

void scheduler_print_stats(uint32_t cpu_id) {
    if (cpu_id >= num_cpus) return;
    runqueue_t *rq = &runqueues[cpu_id];
    vga_printf("[SCHED] CPU%u: tasks=%llu  load=%llu  ticks=%llu  idle=%llu%%\n",
               cpu_id,
               (unsigned long long)rq->total_tasks,
               (unsigned long long)rq->load,
               (unsigned long long)rq->tick_count,
               rq->tick_count > 0 ?
                   (unsigned long long)(rq->idle_time * 100 / rq->tick_count) : 0);

    /* Print per-priority queue stats */
    for (int p = 0; p <= MAX_PRIORITY; p++) {
        if (rq->queue_sizes[p] > 0) {
            vga_printf("         P%03d: %u task(s)\n", p, rq->queue_sizes[p]);
        }
    }
}
