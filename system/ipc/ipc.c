/*
 * NeonOS IPC Subsystem
 * Inter-Process Communication: Pipes, Message Queues, Shared Memory
 *
 * Three mechanisms:
 *  1. PIPES       – anonymous byte-stream, producer/consumer
 *  2. MSG QUEUES  – typed message passing with priority
 *  3. SHARED MEM  – mapped memory regions shared between processes
 *
 * All are accessible via syscall and have capability checks.
 */

#include "ipc.h"
#include "../../kernel/core/kernel.h"
#include "../../kernel/memory/heap.h"
#include "../../kernel/memory/paging.h"
#include "../../kernel/process/process.h"
#include "../../kernel/process/scheduler.h"

/* ═══════════════════════════════════════════════════════════════════
   ── SECTION 1: PIPES ───────────────────────────────────────────
   ═══════════════════════════════════════════════════════════════════ */

#define PIPE_BUF_SIZE    65536   /* 64 KB ring buffer                */
#define PIPE_MAX         4096    /* max open pipes system-wide       */

typedef struct pipe {
    uint8_t  buf[PIPE_BUF_SIZE];
    uint32_t read_pos;
    uint32_t write_pos;
    uint32_t data_len;           /* bytes currently in buffer        */

    int      readers;            /* open reader count                */
    int      writers;            /* open writer count                */

    bool     closed;
    uint32_t id;

    /* Waitqueues for blocking I/O */
    wait_queue_t read_wq;
    wait_queue_t write_wq;

    spinlock_t lock;
} pipe_t;

static pipe_t  *pipe_table[PIPE_MAX];
static uint32_t pipe_next_id = 1;
static spinlock_t pipe_table_lock;

/*
 * pipe_create - allocate a new pipe, return (read_fd, write_fd) pair
 */
int pipe_create(int fds[2]) {
    pipe_t *p = (pipe_t *)kcalloc(1, sizeof(pipe_t));
    if (!p) return -ENOMEM;

    p->readers = 1;
    p->writers = 1;
    p->id      = pipe_next_id++;
    spinlock_init(&p->lock);
    waitqueue_init(&p->read_wq);
    waitqueue_init(&p->write_wq);

    spin_lock(&pipe_table_lock);
    bool placed = false;
    for (int i = 0; i < PIPE_MAX; i++) {
        if (!pipe_table[i]) {
            pipe_table[i] = p;
            placed = true;
            break;
        }
    }
    spin_unlock(&pipe_table_lock);

    if (!placed) { kfree(p); return -EMFILE; }

    /* Allocate file descriptors in the current process */
    fds[0] = fd_alloc_pipe(p, O_RDONLY);   /* read end  */
    fds[1] = fd_alloc_pipe(p, O_WRONLY);   /* write end */

    if (fds[0] < 0 || fds[1] < 0) {
        kfree(p); return -EMFILE;
    }
    return 0;
}

/*
 * pipe_read - read up to `count` bytes, block if empty
 */
ssize_t pipe_read(pipe_t *p, void *buf, size_t count) {
    if (!p || !buf) return -EINVAL;

    spin_lock(&p->lock);

    /* Block until data available or write end closed */
    while (p->data_len == 0) {
        if (p->writers == 0) {
            spin_unlock(&p->lock);
            return 0;           /* EOF */
        }
        /* Release lock, sleep, reacquire */
        spin_unlock(&p->lock);
        waitqueue_sleep(&p->read_wq);
        spin_lock(&p->lock);
    }

    size_t   to_read = MIN(count, p->data_len);
    uint8_t *dst     = (uint8_t *)buf;
    size_t   done    = 0;

    while (done < to_read) {
        size_t chunk = MIN(to_read - done,
                           PIPE_BUF_SIZE - p->read_pos);
        memcpy(dst + done, p->buf + p->read_pos, chunk);
        p->read_pos = (p->read_pos + chunk) % PIPE_BUF_SIZE;
        p->data_len -= chunk;
        done        += chunk;
    }

    spin_unlock(&p->lock);

    /* Wake any blocked writers */
    waitqueue_wake_all(&p->write_wq);

    return (ssize_t)done;
}

/*
 * pipe_write - write `count` bytes, block if full (PIPE_BUF_SIZE)
 */
ssize_t pipe_write(pipe_t *p, const void *buf, size_t count) {
    if (!p || !buf) return -EINVAL;
    if (p->readers == 0) return -EPIPE;   /* send SIGPIPE to caller  */

    const uint8_t *src  = (const uint8_t *)buf;
    size_t         done = 0;

    while (done < count) {
        spin_lock(&p->lock);

        size_t space = PIPE_BUF_SIZE - p->data_len;
        while (space == 0) {
            if (p->readers == 0) {
                spin_unlock(&p->lock);
                return (done > 0) ? (ssize_t)done : -EPIPE;
            }
            spin_unlock(&p->lock);
            waitqueue_sleep(&p->write_wq);
            spin_lock(&p->lock);
            space = PIPE_BUF_SIZE - p->data_len;
        }

        size_t chunk = MIN(count - done, space);

        /* Handle ring-buffer wrap */
        size_t first = MIN(chunk, PIPE_BUF_SIZE - p->write_pos);
        memcpy(p->buf + p->write_pos, src + done, first);
        if (first < chunk)
            memcpy(p->buf, src + done + first, chunk - first);

        p->write_pos = (p->write_pos + chunk) % PIPE_BUF_SIZE;
        p->data_len += chunk;
        done        += chunk;

        spin_unlock(&p->lock);
        waitqueue_wake_all(&p->read_wq);
    }

    return (ssize_t)done;
}

/*
 * pipe_close_read / pipe_close_write
 */
void pipe_close_read(pipe_t *p) {
    spin_lock(&p->lock);
    if (--p->readers == 0) waitqueue_wake_all(&p->write_wq);
    bool destroy = (p->readers == 0 && p->writers == 0);
    spin_unlock(&p->lock);
    if (destroy) kfree(p);
}

void pipe_close_write(pipe_t *p) {
    spin_lock(&p->lock);
    if (--p->writers == 0) waitqueue_wake_all(&p->read_wq);
    bool destroy = (p->readers == 0 && p->writers == 0);
    spin_unlock(&p->lock);
    if (destroy) kfree(p);
}

/* ═══════════════════════════════════════════════════════════════════
   ── SECTION 2: MESSAGE QUEUES ──────────────────────────────────
   ═══════════════════════════════════════════════════════════════════ */

#define MQ_MAX        256        /* max queues system-wide           */
#define MQ_MSG_MAX    128        /* messages per queue               */
#define MQ_MSGSIZE    8192       /* max bytes per message            */
#define MQ_PRIO_MAX   32        /* priority levels                   */

typedef struct mq_message {
    uint32_t         priority;
    size_t           size;
    uint8_t         *data;
    struct mq_message *next;
} mq_message_t;

typedef struct mq {
    uint32_t    id;
    char        name[64];

    uint32_t    msg_count;
    uint32_t    msg_max;
    size_t      msgsize_max;

    /* Priority queue: one list per priority level */
    mq_message_t *head[MQ_PRIO_MAX];
    mq_message_t *tail[MQ_PRIO_MAX];
    uint32_t      count[MQ_PRIO_MAX];

    wait_queue_t send_wq;
    wait_queue_t recv_wq;
    spinlock_t   lock;

    uid_t        owner;
    uint32_t     mode;
    bool         unlinked;      /* mq_unlink called but refs remain  */
    int          refcount;
} mq_t;

static mq_t    *mq_table[MQ_MAX];
static uint32_t mq_next_id = 1;
static spinlock_t mq_table_lock;

/*
 * mq_open - create or open a named message queue
 */
int mq_open(const char *name, int flags, uint32_t mode,
             uint32_t msg_max, size_t msgsize) {
    if (!name || strlen(name) >= 64) return -EINVAL;
    if (msgsize  > MQ_MSGSIZE) msgsize  = MQ_MSGSIZE;
    if (msg_max  > MQ_MSG_MAX) msg_max  = MQ_MSG_MAX;

    spin_lock(&mq_table_lock);

    /* Search for existing queue by name */
    for (int i = 0; i < MQ_MAX; i++) {
        if (mq_table[i] && strcmp(mq_table[i]->name, name) == 0) {
            if (flags & O_EXCL) { spin_unlock(&mq_table_lock); return -EEXIST; }
            mq_table[i]->refcount++;
            spin_unlock(&mq_table_lock);
            return i;   /* return table index as descriptor */
        }
    }

    if (!(flags & O_CREAT)) { spin_unlock(&mq_table_lock); return -ENOENT; }

    /* Allocate new queue */
    mq_t *q = (mq_t *)kcalloc(1, sizeof(mq_t));
    if (!q) { spin_unlock(&mq_table_lock); return -ENOMEM; }

    q->id          = mq_next_id++;
    q->msg_max     = msg_max ? msg_max : MQ_MSG_MAX;
    q->msgsize_max = msgsize ? msgsize : MQ_MSGSIZE;
    q->mode        = mode;
    q->owner       = get_current_uid();
    q->refcount    = 1;
    strncpy(q->name, name, 63);
    spinlock_init(&q->lock);
    waitqueue_init(&q->send_wq);
    waitqueue_init(&q->recv_wq);

    for (int i = 0; i < MQ_MAX; i++) {
        if (!mq_table[i]) {
            mq_table[i] = q;
            spin_unlock(&mq_table_lock);
            return i;
        }
    }

    spin_unlock(&mq_table_lock);
    kfree(q);
    return -EMFILE;
}

/*
 * mq_send - enqueue a message at given priority (0 = lowest)
 */
int mq_send(int mqd, const void *buf, size_t len, uint32_t prio) {
    if (mqd < 0 || mqd >= MQ_MAX || !mq_table[mqd]) return -EBADF;
    if (!buf || len == 0)                              return -EINVAL;
    if (prio >= MQ_PRIO_MAX)                           return -EINVAL;

    mq_t *q = mq_table[mqd];

    if (len > q->msgsize_max) return -EMSGSIZE;

    spin_lock(&q->lock);

    /* Block if queue full */
    while (q->msg_count >= q->msg_max) {
        spin_unlock(&q->lock);
        waitqueue_sleep(&q->send_wq);
        spin_lock(&q->lock);
        if (q->unlinked) { spin_unlock(&q->lock); return -EBADF; }
    }

    /* Allocate message */
    mq_message_t *msg = (mq_message_t *)kmalloc(sizeof(mq_message_t));
    if (!msg) { spin_unlock(&q->lock); return -ENOMEM; }

    msg->data = (uint8_t *)kmalloc(len);
    if (!msg->data) { kfree(msg); spin_unlock(&q->lock); return -ENOMEM; }

    memcpy(msg->data, buf, len);
    msg->size     = len;
    msg->priority = prio;
    msg->next     = NULL;

    /* Append to appropriate priority list */
    if (q->tail[prio]) {
        q->tail[prio]->next = msg;
    } else {
        q->head[prio] = msg;
    }
    q->tail[prio] = msg;
    q->count[prio]++;
    q->msg_count++;

    spin_unlock(&q->lock);
    waitqueue_wake_one(&q->recv_wq);

    return 0;
}

/*
 * mq_receive - dequeue highest-priority message, block if empty
 */
ssize_t mq_receive(int mqd, void *buf, size_t buflen, uint32_t *prio_out) {
    if (mqd < 0 || mqd >= MQ_MAX || !mq_table[mqd]) return -EBADF;
    if (!buf || buflen == 0)                           return -EINVAL;

    mq_t *q = mq_table[mqd];

    spin_lock(&q->lock);

    while (q->msg_count == 0) {
        if (q->unlinked) { spin_unlock(&q->lock); return -EBADF; }
        spin_unlock(&q->lock);
        waitqueue_sleep(&q->recv_wq);
        spin_lock(&q->lock);
    }

    /* Find highest priority non-empty list */
    mq_message_t *msg = NULL;
    int found_prio = -1;
    for (int p = MQ_PRIO_MAX - 1; p >= 0; p--) {
        if (q->head[p]) {
            msg        = q->head[p];
            found_prio = p;
            break;
        }
    }

    if (!msg) { spin_unlock(&q->lock); return -EIO; }

    if (msg->size > buflen) { spin_unlock(&q->lock); return -EMSGSIZE; }

    /* Dequeue */
    q->head[found_prio] = msg->next;
    if (!q->head[found_prio]) q->tail[found_prio] = NULL;
    q->count[found_prio]--;
    q->msg_count--;

    spin_unlock(&q->lock);
    waitqueue_wake_one(&q->send_wq);

    memcpy(buf, msg->data, msg->size);
    ssize_t sz = (ssize_t)msg->size;
    if (prio_out) *prio_out = (uint32_t)found_prio;

    kfree(msg->data);
    kfree(msg);

    return sz;
}

/*
 * mq_close / mq_unlink
 */
int mq_close(int mqd) {
    if (mqd < 0 || mqd >= MQ_MAX || !mq_table[mqd]) return -EBADF;
    mq_t *q = mq_table[mqd];

    spin_lock(&mq_table_lock);
    if (--q->refcount == 0 || q->unlinked) {
        mq_table[mqd] = NULL;
        /* Drain remaining messages */
        for (int p = 0; p < MQ_PRIO_MAX; p++) {
            mq_message_t *m = q->head[p];
            while (m) {
                mq_message_t *nx = m->next;
                kfree(m->data);
                kfree(m);
                m = nx;
            }
        }
        kfree(q);
    }
    spin_unlock(&mq_table_lock);
    return 0;
}

int mq_unlink(const char *name) {
    spin_lock(&mq_table_lock);
    for (int i = 0; i < MQ_MAX; i++) {
        if (mq_table[i] && strcmp(mq_table[i]->name, name) == 0) {
            mq_table[i]->unlinked = true;
            waitqueue_wake_all(&mq_table[i]->recv_wq);
            waitqueue_wake_all(&mq_table[i]->send_wq);
            spin_unlock(&mq_table_lock);
            return 0;
        }
    }
    spin_unlock(&mq_table_lock);
    return -ENOENT;
}

/* ═══════════════════════════════════════════════════════════════════
   ── SECTION 3: SHARED MEMORY ───────────────────────────────────
   ═══════════════════════════════════════════════════════════════════ */

#define SHM_MAX         1024
#define SHM_PAGE_SIZE   4096
#define SHM_MAX_SIZE    (256UL * 1024 * 1024)  /* 256 MB per segment */

typedef struct shm_segment {
    uint32_t  id;
    size_t    size;               /* in bytes, page-aligned           */
    uint32_t  n_pages;
    uint64_t *phys_pages;         /* physical page addresses          */

    uid_t     owner;
    uint32_t  mode;
    int       refcount;           /* number of current attachments    */

    bool      marked_for_delete;  /* shmctl(IPC_RMID) called         */
    spinlock_t lock;
} shm_segment_t;

static shm_segment_t *shm_table[SHM_MAX];
static uint32_t shm_next_id = 1;
static spinlock_t shm_table_lock;

/*
 * shm_create - allocate a new shared memory segment
 * Returns segment id (shmid)
 */
int shm_create(size_t size, uint32_t mode) {
    if (size == 0 || size > SHM_MAX_SIZE) return -EINVAL;

    /* Page-align size */
    size = ALIGN(size, SHM_PAGE_SIZE);
    uint32_t n_pages = size / SHM_PAGE_SIZE;

    shm_segment_t *seg = (shm_segment_t *)kcalloc(1, sizeof(shm_segment_t));
    if (!seg) return -ENOMEM;

    seg->phys_pages = (uint64_t *)kcalloc(n_pages, sizeof(uint64_t));
    if (!seg->phys_pages) { kfree(seg); return -ENOMEM; }

    /* Allocate physical pages */
    for (uint32_t i = 0; i < n_pages; i++) {
        seg->phys_pages[i] = pmm_alloc_page();
        if (!seg->phys_pages[i]) {
            /* Roll back already-allocated pages */
            for (uint32_t j = 0; j < i; j++) pmm_free_page(seg->phys_pages[j]);
            kfree(seg->phys_pages);
            kfree(seg);
            return -ENOMEM;
        }
        /* Zero-fill each new page */
        void *vaddr = (void *)(KERNEL_VIRTUAL_BASE + seg->phys_pages[i]);
        memset(vaddr, 0, SHM_PAGE_SIZE);
    }

    seg->id       = shm_next_id++;
    seg->size     = size;
    seg->n_pages  = n_pages;
    seg->mode     = mode;
    seg->owner    = get_current_uid();
    seg->refcount = 0;
    spinlock_init(&seg->lock);

    spin_lock(&shm_table_lock);
    for (int i = 0; i < SHM_MAX; i++) {
        if (!shm_table[i]) {
            shm_table[i] = seg;
            spin_unlock(&shm_table_lock);
            return i;    /* return table index as shmid */
        }
    }
    spin_unlock(&shm_table_lock);

    /* No slot available – free everything */
    for (uint32_t i = 0; i < n_pages; i++) pmm_free_page(seg->phys_pages[i]);
    kfree(seg->phys_pages);
    kfree(seg);
    return -EMFILE;
}

/*
 * shm_attach - map segment into current process's virtual address space
 * Returns virtual address of the mapping, or NULL on failure.
 */
void *shm_attach(int shmid, void *addr_hint, int flags) {
    if (shmid < 0 || shmid >= SHM_MAX || !shm_table[shmid]) return NULL;

    shm_segment_t *seg = shm_table[shmid];

    /* Permission check */
    if (seg->owner != get_current_uid() && !(seg->mode & 0004))
        return NULL;

    spin_lock(&seg->lock);

    /* Find a free virtual range in user space (simple bump pointer) */
    uint64_t vaddr = find_free_vaddr(get_current_process()->page_dir,
                                      seg->size, addr_hint);
    if (!vaddr) { spin_unlock(&seg->lock); return NULL; }

    uint32_t map_flags = PAGE_PRESENT | PAGE_USER;
    if (!(flags & SHM_RDONLY)) map_flags |= PAGE_WRITE;

    for (uint32_t i = 0; i < seg->n_pages; i++) {
        int err = paging_map_user(get_current_process()->page_dir,
                                   vaddr + i * SHM_PAGE_SIZE,
                                   seg->phys_pages[i],
                                   map_flags);
        if (err) {
            /* Unmap already-mapped pages */
            for (uint32_t j = 0; j < i; j++) {
                paging_unmap_user(get_current_process()->page_dir,
                                   vaddr + j * SHM_PAGE_SIZE);
            }
            spin_unlock(&seg->lock);
            return NULL;
        }
    }

    seg->refcount++;
    spin_unlock(&seg->lock);

    /* Record in process shm list for cleanup on exit */
    process_add_shm_attachment(get_current_process(), shmid,
                                (void *)vaddr, seg->size);

    return (void *)vaddr;
}

/*
 * shm_detach - unmap a previously attached segment
 */
int shm_detach(void *addr) {
    process_t *proc = get_current_process();

    int shmid = process_find_shm_by_addr(proc, addr);
    if (shmid < 0) return -EINVAL;

    shm_segment_t *seg = shm_table[shmid];
    if (!seg) return -EINVAL;

    /* Unmap pages from process address space */
    for (uint32_t i = 0; i < seg->n_pages; i++) {
        paging_unmap_user(proc->page_dir,
                          (uint64_t)addr + i * SHM_PAGE_SIZE);
    }

    process_remove_shm_attachment(proc, shmid);

    spin_lock(&seg->lock);
    seg->refcount--;
    bool destroy = (seg->refcount == 0 && seg->marked_for_delete);
    spin_unlock(&seg->lock);

    if (destroy) shm_destroy(shmid);

    return 0;
}

/*
 * shm_destroy - free all physical pages and remove segment
 */
int shm_destroy(int shmid) {
    if (shmid < 0 || shmid >= SHM_MAX || !shm_table[shmid]) return -EINVAL;

    shm_segment_t *seg = shm_table[shmid];

    spin_lock(&seg->lock);
    if (seg->refcount > 0) {
        /* Mark for deferred deletion when last detach happens */
        seg->marked_for_delete = true;
        spin_unlock(&seg->lock);
        return 0;
    }
    spin_unlock(&seg->lock);

    spin_lock(&shm_table_lock);
    shm_table[shmid] = NULL;
    spin_unlock(&shm_table_lock);

    for (uint32_t i = 0; i < seg->n_pages; i++)
        pmm_free_page(seg->phys_pages[i]);

    kfree(seg->phys_pages);
    kfree(seg);
    return 0;
}

/*
 * shm_stat - query info about a segment
 */
int shm_stat(int shmid, shm_info_t *info) {
    if (shmid < 0 || shmid >= SHM_MAX || !shm_table[shmid]) return -EINVAL;
    shm_segment_t *seg = shm_table[shmid];
    spin_lock(&seg->lock);
    info->shmid    = seg->id;
    info->size     = seg->size;
    info->n_attach = seg->refcount;
    info->owner    = seg->owner;
    info->mode     = seg->mode;
    spin_unlock(&seg->lock);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════
   ── SECTION 4: SUBSYSTEM INIT ──────────────────────────────────
   ═══════════════════════════════════════════════════════════════════ */

void ipc_init(void) {
    spinlock_init(&pipe_table_lock);
    spinlock_init(&mq_table_lock);
    spinlock_init(&shm_table_lock);

    memset(pipe_table, 0, sizeof(pipe_table));
    memset(mq_table,   0, sizeof(mq_table));
    memset(shm_table,  0, sizeof(shm_table));
}

/* ═══════════════════════════════════════════════════════════════════
   ── SECTION 5: SYSCALL GLUE ────────────────────────────────────
   ═══════════════════════════════════════════════════════════════════ */

/*
 * sys_pipe2 - create pipe with flags (O_CLOEXEC, O_NONBLOCK)
 */
int sys_pipe2(int *fds, int flags) {
    int tmp[2];
    int err = pipe_create(tmp);
    if (err < 0) return err;
    if (copy_to_user(fds, tmp, sizeof(tmp)) < 0) return -EFAULT;
    (void)flags;   /* TODO: apply O_CLOEXEC / O_NONBLOCK             */
    return 0;
}

/*
 * sys_mq_open / send / receive / close / unlink
 */
int sys_mq_open(const char __user *name, int flags, uint32_t mode,
                 uint32_t msg_max, size_t msgsize) {
    char kname[64];
    if (strncpy_from_user(kname, name, sizeof(kname)) < 0) return -EFAULT;
    return mq_open(kname, flags, mode, msg_max, msgsize);
}

int sys_mq_send(int mqd, const void __user *buf, size_t len, uint32_t prio) {
    /* FIX: foydalanuvchidan kelgan len chegarasiz bo'lishi mumkin —
     *       kmalloc(len) dan OLDIN tekshirish kerak.
     *       Aks holda: heap overflow / kernel panic. */
    if (len == 0 || len > MQ_MSGSIZE) return -EMSGSIZE;
    void *kbuf = kmalloc(len);
    if (!kbuf) return -ENOMEM;
    if (copy_from_user(kbuf, buf, len) < 0) { kfree(kbuf); return -EFAULT; }
    int ret = mq_send(mqd, kbuf, len, prio);
    kfree(kbuf);
    return ret;
}

ssize_t sys_mq_receive(int mqd, void __user *buf, size_t buflen,
                        uint32_t __user *prio) {
    /* FIX: buflen tekshiruvi */
    if (buflen == 0 || buflen > MQ_MSGSIZE) return -EMSGSIZE;
    void *kbuf = kmalloc(buflen);
    if (!kbuf) return -ENOMEM;
    uint32_t kprio = 0;
    ssize_t n = mq_receive(mqd, kbuf, buflen, &kprio);
    if (n > 0) {
        if (copy_to_user(buf, kbuf, n) < 0) { kfree(kbuf); return -EFAULT; }
        if (prio && copy_to_user(prio, &kprio, sizeof(uint32_t)) < 0)
            { kfree(kbuf); return -EFAULT; }
    }
    kfree(kbuf);
    return n;
}

/*
 * sys_shmget / shmat / shmdt / shmctl
 */
int sys_shmget(uint32_t key, size_t size, int flags) {
    (void)key;    /* NeonOS uses anonymous shm; key is ignored         */
    return shm_create(size, flags & 0777);
}

void *sys_shmat(int shmid, const void __user *shmaddr, int flags) {
    return shm_attach(shmid, (void *)shmaddr, flags);
}

int sys_shmdt(const void __user *shmaddr) {
    return shm_detach((void *)shmaddr);
}

int sys_shmctl(int shmid, int cmd, void __user *buf) {
    switch (cmd) {
        case IPC_RMID:
            return shm_destroy(shmid);
        case IPC_STAT: {
            shm_info_t info;
            int err = shm_stat(shmid, &info);
            if (err) return err;
            return copy_to_user(buf, &info, sizeof(info)) ? -EFAULT : 0;
        }
        default:
            return -EINVAL;
    }
}
