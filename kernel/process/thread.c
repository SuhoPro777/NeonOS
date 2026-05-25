/*
 * NeonOS Thread Management
 * =========================
 * POSIX-compatible threading: create, join, mutex, condvar, semaphore.
 */

#include "thread.h"
#include "process.h"
#include "scheduler.h"
#include "../memory/heap.h"
#include "../core/kernel.h"

#define MAX_THREADS      4096
#define THREAD_STACK_SZ  (64 * 1024)   /* 64KB default stack */

typedef enum {
    THREAD_CREATED   = 0,
    THREAD_RUNNABLE  = 1,
    THREAD_RUNNING   = 2,
    THREAD_BLOCKED   = 3,
    THREAD_ZOMBIE    = 4,
} thread_state_t;

typedef struct thread {
    uint64_t     tid;
    pid_t        pid;            /* Owning process */
    thread_state_t state;
    void        *(*start_fn)(void *);
    void        *arg;
    void        *retval;
    uint8_t     *stack;
    size_t       stack_size;
    cpu_context_t context;
    struct thread *next;
    /* TLS */
    void        *tls;
    /* Signals */
    uint64_t     sig_mask;
    uint64_t     sig_pending;
    /* Scheduling */
    int          priority;
    uint64_t     ticks;
    /* Join */
    bool         joinable;
    struct thread *joiner;       /* Thread waiting to join */
} thread_t;

/* Mutex */
typedef struct {
    int       locked;
    thread_t *owner;
    thread_t *waiters;
    int       type;   /* NORMAL, RECURSIVE, ERRORCHECK */
    int       lock_count;
} mutex_t;

/* Condition variable */
typedef struct {
    thread_t *waiters;
    mutex_t  *mutex;
} condvar_t;

/* Semaphore */
typedef struct {
    int       value;
    thread_t *waiters;
} semaphore_t;

static thread_t *thread_table[MAX_THREADS];
static uint64_t  next_tid = 1;

/*
 * thread_create - Create a new thread
 */
int thread_create(uint64_t *tid_out, void *(*start_fn)(void *), void *arg,
                  int priority, size_t stack_size) {
    thread_t *t = kmalloc(sizeof(thread_t));
    if (!t) return -ENOMEM;

    if (stack_size == 0) stack_size = THREAD_STACK_SZ;
    t->stack = kmalloc(stack_size);
    if (!t->stack) { kfree(t); return -ENOMEM; }

    t->tid        = next_tid++;
    t->pid        = get_current_pid();
    t->state      = THREAD_CREATED;
    t->start_fn   = start_fn;
    t->arg        = arg;
    t->stack_size = stack_size;
    t->priority   = priority;
    t->joinable   = true;
    t->joiner     = NULL;
    t->ticks      = 0;
    t->sig_mask   = 0;
    t->sig_pending= 0;

    /* Set up stack frame */
    uint64_t *sp = (uint64_t *)(t->stack + stack_size);
    *(--sp) = (uint64_t)thread_exit_trampoline;  /* Return address */
    t->context.rsp = (uint64_t)sp;
    t->context.rip = (uint64_t)start_fn;
    t->context.rdi = (uint64_t)arg;   /* First argument (System V AMD64 ABI) */

    /* Set up TLS */
    t->tls = kmalloc(4096);
    if (t->tls) memset(t->tls, 0, 4096);

    /* Register in thread table */
    thread_table[t->tid % MAX_THREADS] = t;

    /* Add to scheduler */
    t->state = THREAD_RUNNABLE;
    scheduler_add_thread(t);

    if (tid_out) *tid_out = t->tid;
    return 0;
}

/*
 * thread_join - Wait for thread to finish
 */
int thread_join(uint64_t tid, void **retval) {
    thread_t *target = thread_table[tid % MAX_THREADS];
    if (!target || target->tid != tid) return -EINVAL;
    if (!target->joinable) return -EINVAL;
    if (target->joiner) return -EINVAL;  /* Already being joined */

    thread_t *current = get_current_thread();
    if (target->state != THREAD_ZOMBIE) {
        target->joiner = current;
        current->state = THREAD_BLOCKED;
        schedule();
    }

    if (retval) *retval = target->retval;

    /* Clean up target thread */
    kfree(target->stack);
    if (target->tls) kfree(target->tls);
    thread_table[tid % MAX_THREADS] = NULL;
    kfree(target);
    return 0;
}

/*
 * thread_exit - Exit current thread
 */
void thread_exit(void *retval) {
    thread_t *t = get_current_thread();
    t->retval = retval;
    t->state  = THREAD_ZOMBIE;

    /* Wake up joiner if any */
    if (t->joiner) {
        t->joiner->state = THREAD_RUNNABLE;
        scheduler_add_thread(t->joiner);
        t->joiner = NULL;
    }

    schedule();
    /* Never returns */
}

/* Called when thread function returns */
static void thread_exit_trampoline(void) {
    thread_exit(NULL);
}

/* ─── Mutex ──────────────────────────────────────────────── */

mutex_t *mutex_create(int type) {
    mutex_t *m = kmalloc(sizeof(mutex_t));
    if (!m) return NULL;
    m->locked     = 0;
    m->owner      = NULL;
    m->waiters    = NULL;
    m->type       = type;
    m->lock_count = 0;
    return m;
}

int mutex_lock(mutex_t *m) {
    thread_t *current = get_current_thread();

    /* Recursive mutex: same thread can re-lock */
    if (m->type == MUTEX_RECURSIVE && m->owner == current) {
        m->lock_count++;
        return 0;
    }

    while (__atomic_test_and_set(&m->locked, __ATOMIC_ACQUIRE)) {
        /* Spin briefly, then yield */
        for (int i = 0; i < 100; i++) {
            if (!m->locked) goto retry;
            cpu_relax();
        }
        /* Add to waiters and block */
        current->next = m->waiters;
        m->waiters    = current;
        current->state= THREAD_BLOCKED;
        schedule();
retry:;
    }

    m->owner      = current;
    m->lock_count = 1;
    return 0;
}

int mutex_unlock(mutex_t *m) {
    thread_t *current = get_current_thread();
    if (m->owner != current) return -EPERM;

    if (m->type == MUTEX_RECURSIVE && m->lock_count > 1) {
        m->lock_count--;
        return 0;
    }

    m->owner      = NULL;
    m->lock_count = 0;

    /* Wake up first waiter */
    if (m->waiters) {
        thread_t *waiter = m->waiters;
        m->waiters       = waiter->next;
        waiter->next     = NULL;
        waiter->state    = THREAD_RUNNABLE;
        scheduler_add_thread(waiter);
    }

    __atomic_clear(&m->locked, __ATOMIC_RELEASE);
    return 0;
}

/* ─── Condition Variable ─────────────────────────────────── */

condvar_t *condvar_create(void) {
    condvar_t *cv = kmalloc(sizeof(condvar_t));
    if (!cv) return NULL;
    cv->waiters = NULL;
    cv->mutex   = NULL;
    return cv;
}

int condvar_wait(condvar_t *cv, mutex_t *m) {
    thread_t *current = get_current_thread();

    /* Add to waiters */
    current->next = cv->waiters;
    cv->waiters   = current;
    cv->mutex     = m;

    /* Release mutex and sleep */
    mutex_unlock(m);
    current->state = THREAD_BLOCKED;
    schedule();

    /* Re-acquire mutex on wake */
    return mutex_lock(m);
}

int condvar_signal(condvar_t *cv) {
    if (!cv->waiters) return 0;
    thread_t *waiter = cv->waiters;
    cv->waiters      = waiter->next;
    waiter->next     = NULL;
    waiter->state    = THREAD_RUNNABLE;
    scheduler_add_thread(waiter);
    return 0;
}

int condvar_broadcast(condvar_t *cv) {
    while (cv->waiters) condvar_signal(cv);
    return 0;
}

/* ─── Semaphore ──────────────────────────────────────────── */

semaphore_t *semaphore_create(int initial_value) {
    semaphore_t *s = kmalloc(sizeof(semaphore_t));
    if (!s) return NULL;
    s->value   = initial_value;
    s->waiters = NULL;
    return s;
}

int semaphore_wait(semaphore_t *s) {
    thread_t *current = get_current_thread();
    while (s->value <= 0) {
        current->next = s->waiters;
        s->waiters    = current;
        current->state= THREAD_BLOCKED;
        schedule();
    }
    s->value--;
    return 0;
}

int semaphore_post(semaphore_t *s) {
    s->value++;
    if (s->waiters) {
        thread_t *w = s->waiters;
        s->waiters   = w->next;
        w->next      = NULL;
        w->state     = THREAD_RUNNABLE;
        scheduler_add_thread(w);
    }
    return 0;
}
