/*
 * NeonOS Process Scheduler
 * Implements Round-Robin + Priority-based scheduling
 * with support for real-time tasks
 */

#include "scheduler.h"
#include "process.h"
#include "../core/kernel.h"
#include "../memory/heap.h"
#include "../interrupt/idt.h"

#define MAX_PROCESSES    1024
#define TIME_SLICE_MS    10
#define PRIORITY_LEVELS  8
#define RT_PRIORITY      7
#define HIGH_PRIORITY    5
#define NORMAL_PRIORITY  3
#define LOW_PRIORITY     1

/* Run queues for each priority level */
static process_queue_t run_queues[PRIORITY_LEVELS];
static process_t *idle_process = NULL;
static process_t *current_process = NULL;
static uint64_t  scheduler_ticks = 0;
static bool      scheduler_running = false;

/* Process table */
static process_t *process_table[MAX_PROCESSES];
static pid_t     next_pid = 1;

/* Statistics */
static uint64_t context_switches = 0;
static uint64_t total_processes  = 0;

/*
 * process_create - Create a new process
 */
process_t *process_create(const char *name, void (*entry)(void),
                           uint8_t priority, uint32_t stack_size) {
    process_t *proc = (process_t *)kmalloc(sizeof(process_t));
    if (!proc) return NULL;

    /* Allocate stack */
    uint8_t *stack = (uint8_t *)kmalloc(stack_size);
    if (!stack) { kfree(proc); return NULL; }

    /* Initialize process structure */
    proc->pid         = next_pid++;
    proc->ppid        = current_process ? current_process->pid : 0;
    proc->state       = PROCESS_READY;
    proc->priority    = priority;
    proc->time_slice  = TIME_SLICE_MS;
    proc->ticks_used  = 0;
    proc->stack_size  = stack_size;
    proc->stack_base  = stack;

    /* Set up process name */
    strncpy(proc->name, name, PROC_NAME_MAX);

    /* Set up kernel stack frame for context switch */
    uint64_t *kstack_top = (uint64_t *)(stack + stack_size);
    *(--kstack_top) = 0x202;          /* RFLAGS (interrupts enabled) */
    *(--kstack_top) = CODE_SEGMENT;   /* CS */
    *(--kstack_top) = (uint64_t)entry; /* RIP */
    *(--kstack_top) = 0;              /* Error code placeholder */
    *(--kstack_top) = 0;              /* RBP */
    *(--kstack_top) = 0;              /* RBX */
    *(--kstack_top) = 0;              /* R12-R15 */
    *(--kstack_top) = 0;
    *(--kstack_top) = 0;
    *(--kstack_top) = 0;

    proc->context.rsp = (uint64_t)kstack_top;
    proc->context.rbp = (uint64_t)(stack + stack_size);

    /* Create virtual address space */
    proc->page_dir = create_address_space();

    /* Initialize file descriptor table */
    for (int i = 0; i < MAX_FDS; i++) {
        proc->fds[i] = NULL;
    }
    /* Standard streams */
    proc->fds[0] = open_stdin();
    proc->fds[1] = open_stdout();
    proc->fds[2] = open_stderr();

    /* Add to process table */
    process_table[proc->pid % MAX_PROCESSES] = proc;
    total_processes++;

    /* Add to run queue */
    queue_push(&run_queues[priority], proc);

    return proc;
}

/*
 * scheduler_tick - Called by timer interrupt
 */
void scheduler_tick(void) {
    scheduler_ticks++;

    if (!scheduler_running || !current_process) return;

    current_process->ticks_used++;
    current_process->total_ticks++;

    /* Check if time slice expired */
    if (current_process->ticks_used >= current_process->time_slice) {
        current_process->ticks_used = 0;

        if (current_process->state == PROCESS_RUNNING) {
            current_process->state = PROCESS_READY;
            queue_push(&run_queues[current_process->priority], current_process);
        }

        schedule();
    }
}

/*
 * schedule - Select next process to run
 */
void schedule(void) {
    process_t *next = NULL;

    /* Select highest priority ready process */
    for (int p = PRIORITY_LEVELS - 1; p >= 0; p--) {
        if (!queue_empty(&run_queues[p])) {
            next = queue_pop(&run_queues[p]);
            break;
        }
    }

    /* Fall back to idle if no processes */
    if (!next) next = idle_process;

    if (next == current_process) return;

    /* Perform context switch */
    process_t *old = current_process;
    current_process = next;
    current_process->state = PROCESS_RUNNING;
    context_switches++;

    /* Switch page tables */
    load_page_directory(next->page_dir);

    /* Switch stacks and registers */
    context_switch(&old->context, &next->context);
}

/*
 * process_exit - Terminate current process
 */
void process_exit(int exit_code) {
    process_t *proc = current_process;
    proc->exit_code = exit_code;
    proc->state     = PROCESS_ZOMBIE;

    /* Send SIGCHLD to parent */
    process_t *parent = get_process(proc->ppid);
    if (parent) {
        send_signal(parent, SIGCHLD);
    }

    /* Free resources */
    close_all_fds(proc);
    /* Page tables freed by parent's wait() */

    /* Remove from process table (keep for wait) */
    total_processes--;

    schedule(); /* Never returns */
}

/*
 * process_wait - Wait for child process
 */
pid_t process_wait(pid_t pid, int *status) {
    current_process->state = PROCESS_BLOCKED;

    while (true) {
        /* Check for zombie children */
        for (int i = 0; i < MAX_PROCESSES; i++) {
            process_t *p = process_table[i];
            if (p && p->ppid == current_process->pid) {
                if (pid == -1 || p->pid == pid) {
                    if (p->state == PROCESS_ZOMBIE) {
                        if (status) *status = p->exit_code;
                        pid_t cpid = p->pid;
                        process_free(p);
                        current_process->state = PROCESS_RUNNING;
                        return cpid;
                    }
                }
            }
        }
        schedule();
    }
}

void scheduler_init(void) {
    /* Initialize run queues */
    for (int i = 0; i < PRIORITY_LEVELS; i++) {
        queue_init(&run_queues[i]);
    }

    /* Create idle process */
    idle_process = process_create("idle", idle_task, 0, 4096);

    /* Register timer callback */
    register_timer_callback(scheduler_tick);
}

void scheduler_start(void) {
    scheduler_running = true;
    current_process = idle_process;
    current_process->state = PROCESS_RUNNING;
    schedule();
}

static void idle_task(void) {
    while (1) { hlt(); }
}
